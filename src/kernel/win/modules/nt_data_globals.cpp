#include "ntoskrnl.hpp"
#include "../win_kernel.hpp"
#include "../defs.hpp"
#include "../per_cpu.hpp"
#include "../user_setup.hpp"
#include "../string.hpp"
#include "../../../util/log.hpp"

#include <cstddef>
#include <utility>
#include <cstdint>
#include <string_view>
#include <vector>
#include <type_traits>
















namespace
{









template <typename T>
	requires std::is_trivially_copyable_v<T>
addr_t write_global(addr_space& space, const proc_module& mod, const std::string_view name,
	const T& value, const bool exported = true)
{
	const auto va = mod.find_symbol(name);

	if (!va)
	{
		if (exported)
			LOG_ERR("{} does not export '{}', so it keeps whatever the image holds",
				mod.name, name);
		else
			LOG_INFO("no symbol for '{}' in {}, so it keeps whatever the image holds",
				name, mod.name);

		return 0;
	}

	if (!mod.contains_addr(*va) || !mod.contains_addr(*va + sizeof(T) - 1))
	{
		LOG_ERR("'{}' resolves to 0x{:X}, which is outside {}", name, *va, mod.name);
		return 0;
	}

	space.write_mem(*va, value);

	if constexpr (std::is_integral_v<T>)
		LOG_INFO("{}!{} at 0x{:X} = 0x{:X}", mod.name, name, *va,
			static_cast<std::uint64_t>(value));
	else
		LOG_INFO("{}!{} at 0x{:X} initialised ({} bytes)", mod.name, name, *va, sizeof(T));

	return *va;
}



addr_t init_list_head(addr_space& space, const proc_module& mod, const std::string_view name,
	const bool exported = true)
{
	const auto va = write_global(space, mod, name, _LIST_ENTRY{}, exported);

	if (va)
		space.write_mem(va, guest_links(va, va));

	return va;
}







void init_debugger_data(addr_space& space, const proc_module& mod)
{
	constexpr std::uint32_t kdbg_owner_tag = 0x4742444B;

	constexpr std::size_t off_owner_tag = 0x10;
	constexpr std::size_t off_size = 0x14;
	constexpr std::size_t off_kern_base = 0x18;
	constexpr std::size_t off_pte_base = 0x360;

	const auto block = mod.find_symbol("KdDebuggerDataBlock");

	if (!block || !mod.contains_addr(*block) || !mod.contains_addr(*block + kdbg_block_size - 1))
	{
		LOG_INFO("no KdDebuggerDataBlock in {}, so a driver that wants PteBase has to hunt "
			"for the self map", mod.name);
		return;
	}

	space.write_mem<std::uint32_t>(*block + off_owner_tag, kdbg_owner_tag);
	space.write_mem<std::uint32_t>(*block + off_size, kdbg_block_size);
	space.write_mem<addr_t>(*block + off_kern_base, mod.addr);

	
	if constexpr (win_target::pte_base)
		space.write_mem<addr_t>(*block + off_pte_base, win_target::pte_base);

	
	if (const auto head = mod.find_symbol("KdpDebuggerDataListHead");
		head && mod.contains_addr(*head))
	{
		space.write_mem(*head, guest_links(*block, *block));
		space.write_mem(*block, guest_links(*head, *head));
	}
	else
	{
		space.write_mem(*block, guest_links(*block, *block));
	}

	LOG_INFO("{}!KdDebuggerDataBlock at 0x{:X}: PteBase 0x{:X}, KernBase 0x{:X}",
		mod.name, *block, win_target::pte_base, mod.addr);
}





constexpr addr_t pfn_database_base = 0xFFFFFA8000000000;




addr_t pfn_database_phys = 0;




[[maybe_unused]] addr_t pte_at_level(addr_t va, const unsigned level)
{
	for (unsigned i = 0; i <= level; ++i)
		va = win_target::pte_base + ((va / 0x1000) & 0xFFFFFFFFFull) * 8;

	return va;
}








void describe_frame(mmu& m, const addr_t pa, const addr_t va, const addr_t table_pa,
	const unsigned level)
{
	const auto page = m.page_size();
	const auto pfn = pa / page;

	if (pfn < lowest_physical_page || pfn > highest_physical_page)
		return;

	_MMPFN entry{};
	entry.u2.ShareCount = 1;
	entry.u3.ReferenceCount = 1;
	entry.u3.e1.PageLocation = 6;   
	entry.u4.PfnExists = 1;
	entry.u4.ResidentPage = 1;
	entry.u4.PteFrame = table_pa / page;

	
	
	if constexpr (win_target::pte_base)
		entry.PteAddress = reinterpret_cast<_MMPTE*>(
			static_cast<std::uintptr_t>(pte_at_level(va, level)));

	m.write_phys(pfn_database_phys + pfn * sizeof(_MMPFN), entry);
}




void forget_frame(mmu& m, const addr_t pa)
{
	const auto pfn = pa / m.page_size();

	if (pfn < lowest_physical_page || pfn > highest_physical_page)
		return;

	m.write_phys(pfn_database_phys + pfn * sizeof(_MMPFN), _MMPFN{});
}








addr_t init_object_type(addr_space& space, const proc_module& mod, const std::string_view global,
	const std::u16string_view name)
{
	const auto addr = space.alloc(sizeof(_OBJECT_TYPE), prot_rw | prot_supervisor);

	if (!addr)
	{
		LOG_ERR("no room for an _OBJECT_TYPE, so {} stays null", global);
		return 0;
	}

	_OBJECT_TYPE type{};
	type.Name = win::init_unicode_string(space, name, prot_rw | prot_supervisor);

	space.write_mem(addr, type);

	
	for (const auto head : { addr + offsetof(_OBJECT_TYPE, TypeList),
		addr + offsetof(_OBJECT_TYPE, CallbackList) })
	{
		space.write_mem(head, guest_links(head, head));
	}

	if (!write_global<addr_t>(space, mod, global, addr))
		return 0;

	return addr;
}





void init_se_exports(addr_space& space, const proc_module& mod)
{
	constexpr std::size_t table_size = 0x400;

	
	constexpr std::uint8_t world_sid[] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };

	const auto var = mod.find_symbol("SeExports");

	if (!var || !mod.contains_addr(*var) || !mod.contains_addr(*var + sizeof(addr_t) - 1))
	{
		LOG_INFO("no SeExports in {}, so security descriptors keep empty slots", mod.name);
		return;
	}

	const auto sid = space.alloc(0x20, prot_rw | prot_supervisor);
	space.write_mem(sid, world_sid, sizeof(world_sid));

	const auto table = space.alloc(table_size, prot_rw | prot_supervisor);

	for (std::size_t off = 0; off < table_size; off += sizeof(addr_t))
		space.write_mem<addr_t>(table + off, sid);

	space.write_mem<addr_t>(*var, table);

	LOG_INFO("{}!SeExports at 0x{:X} -> table 0x{:X} ({} slots, world SID at 0x{:X})",
		mod.name, *var, table, table_size / sizeof(addr_t), sid);
}

}





void modules::init_pfn_database(addr_space& space)
{
	constexpr auto bytes = pfn_database_entries * sizeof(_MMPFN);

	static_assert(bytes == (highest_physical_page + 1) * sizeof(_MMPFN),
		"the database is indexed by raw frame number, so it is as long as the highest frame");

	auto& m = *space.mmu_;

	pfn_database_phys = m.alloc_phys(bytes, prot_rw);

	m.set_page_note([](mmu& mm, const addr_t pa, const addr_t va, const addr_t table_pa,
		const unsigned level, const bool mapped)
	{
		if (mapped)
			describe_frame(mm, pa, va, table_pa, level);
		else
			forget_frame(mm, pa);
	});

	m.map_virt_phys(space, pfn_database_base, pfn_database_phys, bytes,
		prot_rw | prot_supervisor);

	LOG_INFO("pfn database: {} entries of {} bytes at 0x{:X} (physical 0x{:X})",
		pfn_database_entries, sizeof(_MMPFN), pfn_database_base, pfn_database_phys);
}

void modules::init_ntoskrnl_globals(win_kernel_state& state, proc_module& mod)
{
	auto& space = state.kernel_space();

	init_se_exports(space, mod);

	
	write_global<std::uint8_t>(space, mod, "KdDebuggerNotPresent", 1);

	
	
	
	write_global<std::uint8_t>(space, mod, "KdDebuggerEnabled", 0);
	write_global<std::uint8_t>(space, mod, "KdEnteredDebugger", 0);

	
	write_global<addr_t>(space, mod, "PsNtosImageBase", mod.addr, false);

	
	
	write_global<std::uint32_t>(space, mod, "KeTimeIncrement", clock_increment_100ns, false);
	write_global<std::uint32_t>(space, mod, "ExpTickCountMultiplier",
		default_tick_count_multiplier, false);

	init_list_head(space, mod, "PiDDBCacheList", false);
	init_list_head(space, mod, "CallbackListHead", false);
	init_list_head(space, mod, "ExpCallbackListHead", false);

	
	
	if (const auto va = write_global(space, mod, "PiDDBLock", _ERESOURCE{}, false))
	{
		const auto head = va + offsetof(_ERESOURCE, SystemResourcesList);
		space.write_mem(head, guest_links(head, head));
	}

	
	if constexpr (win_target::pte_base)
		write_global<addr_t>(space, mod, "MmPteBase", win_target::pte_base, false);

	
	
	
	if (pfn_database_phys && write_global<addr_t>(space, mod, "MmPfnDatabase",
		pfn_database_base, false))
	{
		LOG_INFO("MmPfnDatabase reads back 0x{:X}",
			space.read_mem<addr_t>(*mod.find_symbol("MmPfnDatabase")));
	}

	init_debugger_data(space, mod);

	
	
	init_object_type(space, mod, "PsProcessType", u"Process");
	init_object_type(space, mod, "PsThreadType", u"Thread");
	init_object_type(space, mod, "IoFileObjectType", u"File");
	init_object_type(space, mod, "MmSectionObjectType", u"Section");
	init_object_type(space, mod, "ExEventObjectType", u"Event");

	
	
	if (const auto va = mod.find_symbol("NtBuildNumber"); va && mod.contains_addr(*va))
	{
		if (const auto build = space.read_mem<std::uint32_t>(*va) & 0xFFFF)
		{
			state.nt_build_number = build;
			LOG_INFO("{} reports build {}", mod.name, build);
		}
		else
		{
			LOG_WARN("{}!NtBuildNumber reads 0, so build {} is reported instead",
				mod.name, state.nt_build_number);
		}
	}

	
	
	
	
	
	state.non_paged_pool_lock = mod.find_symbol("NonPagedPoolLock").value_or(0);

	state.late_globals.ki_processor_block = mod.find_symbol("KiProcessorBlock").value_or(0);
	state.late_globals.ke_number_processors = mod.find_symbol("KeNumberProcessors").value_or(0);
	state.late_globals.ke_active_processors = mod.find_symbol("KeActiveProcessors").value_or(0);

	
	
	
	if (const auto table = mod.find_symbol("HalDispatchTable"))
	{
		if (const auto get_table = mod.find_symbol("HalpAcpiGetTable"))
		{
			space.write_mem<addr_t>(*table + 0xa8, *get_table);
			LOG_INFO("HalDispatchTable+0xA8 -> 0x{:X} (HalpAcpiGetTable)", *get_table);
		}
		else
		{
			LOG_WARN("{} has no HalpAcpiGetTable symbol, so HalDispatchTable+0xA8 stays empty",
				mod.name);
		}

		
		
		
		auto& emu = state.emu();
		const auto default_page = space.alloc(0x1000, prot_rw | prot_exec | prot_supervisor);

		if (default_page)
		{
			const std::vector<std::uint8_t> ret_bytes(0x1000, 0xC3);
			space.write_mem(default_page, ret_bytes.data(), ret_bytes.size());

			emu.hook_code(default_page, default_page + 0xfff,
				[](vcpu& cpu, const addr_t, std::size_t)
				{
					const auto conv = cpu.emu()->call_conv();

					if (conv)
						conv->ret(cpu, std::uint64_t{ 0 });

					cpu.set_pc(cpu.emu()->arch()->ret_addr(cpu));
				});

			const auto pm_table = space.alloc(0x100, prot_rw | prot_supervisor);

			if (pm_table)
			{
				for (std::size_t off = 0; off < 0x100; off += sizeof(addr_t))
					space.write_mem<addr_t>(pm_table + off, default_page);

				if (const auto get_table = mod.find_symbol("HalpAcpiGetTable"))
					space.write_mem<addr_t>(pm_table + 0x58, *get_table);

				const auto register_page = space.alloc(0x1000,
					prot_rw | prot_exec | prot_supervisor);

				if (register_page)
				{
					space.write_mem(register_page, ret_bytes.data(), ret_bytes.size());

					emu.hook_code(register_page, register_page + 0xfff,
						[&space, pm_table](vcpu& cpu, const addr_t, std::size_t)
						{
							const auto conv = cpu.emu()->call_conv();

							if (conv)
							{
								const auto out = conv->arg<addr_t>(cpu, 1);

								if (out)
									space.write_mem<addr_t>(out, pm_table);

								conv->ret(cpu, std::uint64_t{ 0 });
							}

							cpu.set_pc(cpu.emu()->arch()->ret_addr(cpu));
						});

					space.write_mem<addr_t>(*table + 0x68, register_page);
					LOG_INFO("HalDispatchTable+0x68 -> 0x{:X} (ACPI registration, table 0x{:X})",
						register_page, pm_table);
				}
			}
		}
	}
}
