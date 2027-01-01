#pragma once
#include "../kernel.hpp"
#include <cstring>
#include <vector>
#include "../../sym/symbol.hpp"
#include "process.hpp"
#include "exception.hpp"
#include "defs.hpp"
#include "modules/ntoskrnl.hpp"
#include "boot_seed.hpp"
#include "registry.hpp"
#include "filesystem.hpp"
#include "ethread.hpp"
#include "thread.hpp"
#include "driver.hpp"
#include "irp.hpp"
#include "mdl.hpp"
#include "per_cpu.hpp"
#include "objects.hpp"
#include "modules/fltmgr.hpp"
#include "modules/cng.hpp"
#include "modules/ci.hpp"
#include "modules/ndis.hpp"
#include "modules/tbs.hpp"
#include "modules/tdi.hpp"
#include "modules/win32k.hpp"
#include "pool.hpp"
#include "syscalls.hpp"
#include "status.hpp"
#include "../../emu/guest_call.hpp"
#include "../../target.hpp"
#include <cstring>
#include <filesystem>
#include <deque>
#include <limits>
#include <memory>
#include <string>
#include <unordered_map>

struct win_kernel_state : kernel_state
{
	win_obj_manager objs;
	win_pool pool;
	win_registry reg;
	win_filesystem fs;
	std::shared_ptr<win_kernel_proc> sys_proc;
	loaded_module_list_t loaded_module_list;
	active_process_list_t active_process_list;
	emu_object<_KUSER_SHARED_DATA> kuser_shared_data;

	std::unique_ptr<win_syscall> syscalls = make_win_syscall();

	
	guest_caller calls;

	std::unordered_map<addr_t, std::uint64_t> views;

	std::int64_t boot_time = static_cast<std::int64_t>(win_system_time());

	
	
	std::uint32_t nt_build_number = default_build_number;

	
	
	struct late_global_addrs
	{
		addr_t ki_processor_block = 0;
		addr_t ke_number_processors = 0;
		addr_t ke_active_processors = 0;
	};

	late_global_addrs late_globals;

	
	addr_t non_paged_pool_lock = 0;

	
	std::mutex list_mtx_;

	explicit win_kernel_state(const std::shared_ptr<class emu>& emu)
		:	objs(*emu->default_addr_space()),
			pool(*emu->default_addr_space()),
			sys_proc(std::make_shared<win_kernel_proc>(objs.allocate_id(), *this, emu->default_addr_space()))
	{
		emu_ = emu;
		processes[sys_proc->id()] = sys_proc;
		auto& space = *emu->default_addr_space();

		
		
		
		modules::init_pfn_database(space);

		
		fs.load_dir(target::guest_fs_dir, root_dir_narrow);

		const auto ntoskrnl = map_redirect_module("ntoskrnl.exe", modules::register_ntoskrnl);

		if (ntoskrnl)
		{
			
			
			
			if (const auto ps_list = ntoskrnl->find_export("PsLoadedModuleList"))
			{
				loaded_module_list = loaded_module_list_t(space, *ps_list,
					"PsLoadedModuleList", true);
				loaded_module_list.init();
				sys_proc->module_add_cb(*ntoskrnl);
			}

			map_redirect_module("fltmgr.sys", modules::register_fltmgr);
			map_redirect_module("cng.sys", modules::register_cng);
			map_redirect_module("ci.dll", modules::register_ci);
			map_redirect_module("ndis.sys", modules::register_ndis);
			map_redirect_module("tbs.sys", modules::register_tbs);
			map_redirect_module("tdi.sys", modules::register_tdi);
			map_redirect_module("win32k.sys", modules::register_win32k);

			
			
			
			for (const auto name : { "hal.dll", "kd.dll" })
			{
				if (const auto file = sys_proc->open_system_image(name))
					krnl::map_img(*sys_proc, name, file->data(), true, true);
				else
					LOG_WARN("{} is not in {}", name, target::guest_fs_dir);
			}

			if (const auto ps_active = ntoskrnl->find_symbol("PsActiveProcessHead"))
			{
				active_process_list = active_process_list_t(space, *ps_active,
					"PsActiveProcessHead", true);
				active_process_list.init();
			}

			if (active_process_list.address())
			{
				const auto sys_eproc = insert_process(space, sys_proc->id(), "System");
				sys_proc->set_eprocess(sys_eproc);

				if (const auto ps_init = ntoskrnl->find_export("PsInitialSystemProcess"))
					space.write_mem(*ps_init, sys_eproc.address());

				seed_process_list(space);
			}

			build_syscall_table(*ntoskrnl);

			
			
			modules::init_ntoskrnl_globals(*this, *ntoskrnl);
		}

		win::seed_registry(*this);
		win::seed_filesystem(*this);

		// Core devices that exist on every Windows boot, so drivers that open
		// them with IoGetDeviceObjectPointer or NtOpenFile can continue.
		for (const std::string_view stub : { "\\Device\\CNG", "\\Device\\VolMgrControl" })
		{
			if (!find_device(stub))
				create_stub_device(stub);
		}

		space.mmu_->map_virt(space, kuser_shared_data_kernel_va,
			sizeof(_KUSER_SHARED_DATA), prot_rw | prot_supervisor);
		kuser_shared_data = emu_object<_KUSER_SHARED_DATA>(space, kuser_shared_data_kernel_va,
			"KUSER_SHARED_DATA", true);
		kuser_shared_data.write(make_default_kuser_shared_data(1));
		kuser_shared_data.field(&_KUSER_SHARED_DATA::NtBuildNumber).write(nt_build_number);
	}

	
	template <typename F>
	std::shared_ptr<proc_module> map_redirect_module(const std::string_view name, F&& registrar)
	{
		const auto file = sys_proc->open_system_image(name);

		if (!file)
		{
			LOG_WARN("{} is not in {}, so nothing importing from it will map",
				name, target::guest_fs_dir);
			return nullptr;
		}

		const auto mod = kernel_state::map_redirect_module(*sys_proc, name, file->data(), true);

		if (!mod)
		{
			LOG_ERR("failed to map {}", name);
			return nullptr;
		}

		registrar(*this, *mod);

		return mod;
	}

	
	template <typename F>
	void redirect_ntzw(proc_module& mod, const std::string_view base, F&& fn)
	{
		const auto nt = "Nt" + std::string(base);
		const auto zw = "Zw" + std::string(base);
		const auto conv = emu_->call_conv();

		const bool bound_nt = try_redirect(mod, nt, make_redirect(conv, fn));
		const bool bound_zw = try_redirect(mod, zw, make_redirect(conv, fn));

		if (!bound_nt && !bound_zw)
			LOG_ERR("neither {} nor {} is in {}", nt, zw, mod.name);
	}

	std::shared_ptr<windows_process> create_dummy_process(addr_space& space,
		const std::string_view name)
	{
		const auto id = objs.allocate_id();

		auto proc = std::make_shared<windows_process>(
			id, emu_->default_addr_space(), objs, fs);

		proc->set_eprocess(insert_process(space, id, name));

		std::unique_lock lock(proc_mtx_);
		processes[id] = proc;

		return proc;
	}

	
	
	[[nodiscard]] addr_space& kernel_space() const { return *emu_->default_addr_space(); }

	void set_emulator(windows_emulator* e) { emulator_ = e; }
	[[nodiscard]] windows_emulator* emulator() const noexcept { return emulator_; }

	
	
	void publish_processor_count(const std::size_t processors)
	{
		if (kuser_shared_data)
			kuser_shared_data.field(&_KUSER_SHARED_DATA::ActiveProcessorCount)
				.write(static_cast<std::uint32_t>(processors));

		auto& space = kernel_space();

		
		
		
		if (late_globals.ke_number_processors)
		{
			space.write_mem<std::uint8_t>(late_globals.ke_number_processors,
				static_cast<std::uint8_t>(std::min<std::size_t>(processors, 255)));

			LOG_INFO("KeNumberProcessors at 0x{:X} = {}",
				late_globals.ke_number_processors, processors);
		}

		if (late_globals.ke_active_processors)
		{
			space.write_mem<std::uint64_t>(late_globals.ke_active_processors,
				affinity_mask(processors));

			LOG_INFO("KeActiveProcessors at 0x{:X} = 0x{:X}",
				late_globals.ke_active_processors, affinity_mask(processors));
		}
	}

	void build_syscall_table(const proc_module& ntoskrnl)
	{
		if (!syscalls)
			return;

		add_stub_services("ntdll.dll", ntoskrnl);

		if (const auto win32k = sys_proc->find_module("win32k.sys"))
			add_stub_services("win32u.dll", *win32k);
	}

	
	void add_stub_services(const std::string_view name, const proc_module& impl)
	{
		const auto file = fs.open(std::string(system32_dir_narrow) + std::string(name));

		if (!file)
		{
			LOG_WARN("{} is not in the guest filesystem, so its services have no numbers",
				name);
			return;
		}

		const auto image = krnl::pe_virtual_image(file->data());

		if (image.empty())
		{
			LOG_WARN("{} is not a pe image, so its services have no numbers", name);
			return;
		}

		syscalls->add(name, image, impl);
	}

	
	bool dispatch_syscall(vcpu& cpu)
	{
		const auto saved_pc = cpu.pc();
		const auto id = syscalls ? syscalls->id(cpu) : 0;
		const auto handler = syscalls ? syscalls->find(id) : std::nullopt;
		const auto* fn = handler ? find_redirect(*handler) : nullptr;

		if (!fn)
		{
			
			
			const auto sys_name = syscalls ? syscalls->name(id) : std::nullopt;
			const auto fn_name = sys_name
				? std::format("syscall {} (0x{:X})", *sys_name, id)
				: std::format("syscall 0x{:X}", id);
			const auto caller = format_caller(cpu, cpu.pc());
			const auto args = format_call_args(cpu);

			THREAD_LOG_WARN("unimplemented {} called from {} ({}) -> returning 0",
				fn_name, caller, args);

			note_unimplemented_call(sys_name ? std::string(*sys_name) : std::format("syscall 0x{:X}", id),
				caller);

			emu_->call_conv()->ret(cpu, std::uint64_t{0});
			return false;
		}

		try
		{
			(*fn)(cpu);
		}
		catch (const std::exception& e)
		{
			THREAD_LOG_ERR("syscall 0x{:X} faulted: {}", id, e.what());
		}

		
		return cpu.pc() != saved_pc;
	}

	[[nodiscard]] std::shared_ptr<win_thread> find_ethread(const emu_object<_ETHREAD>& ethread)
	{
		if (!ethread)
			return {};

		std::shared_lock lock(proc_mtx_);

		for (const auto& [id, proc] : processes)
		{
			const auto win_proc = std::dynamic_pointer_cast<windows_process>(proc);

			if (!win_proc)
				continue;

			if (auto t = win_proc->find_ethread(ethread))
				return t;
		}

		return {};
	}

	void set_ldr_entry(const addr_t base, const addr_t entry) { ldr_entries_[base] = entry; }

	[[nodiscard]] addr_t ldr_entry(const addr_t base) const
	{
		const auto it = ldr_entries_.find(base);
		return it != ldr_entries_.end() ? it->second : 0;
	}

	struct driver_entry_args
	{
		emu_object<_DRIVER_OBJECT> driver_object;
		emu_object<_UNICODE_STRING> registry_path;
	};

	driver_entry_args create_driver(proc_module& mod, const std::u16string_view service_name)
	{
		auto& space = *emu_->default_addr_space();

		const auto drv = make_default_driver_object({
			.driver_name = win::init_unicode_string(space,
				std::u16string(driver_name_prefix) + std::u16string(service_name),
				prot_rw | prot_supervisor),
			.driver_start = mod.addr,
			.driver_size = mod.size,
			.driver_section = ldr_entry(mod.addr),
			.driver_init = mod.entry_point,
		});

		
		
		
		std::vector<std::uint8_t> body_storage(sizeof(drv) + sizeof(_DRIVER_EXTENSION), 0);
		std::memcpy(body_storage.data(), &drv, sizeof(drv));

		const auto body = objs.create_object(0, body_storage.data(), body_storage.size(),
			{}, prot_rw | prot_supervisor);

		const auto extension_addr = body + sizeof(_DRIVER_OBJECT);

		emu_object<_DRIVER_OBJECT> obj(space, body,
			std::format("DRIVER_OBJECT[{}]", mod.name), true);

		obj.field(&_DRIVER_OBJECT::DriverExtension).write(
			guest_ptr<_DRIVER_EXTENSION>(extension_addr));

		const std::u16string reg_path_str =
			std::u16string(driver_services_key) + std::u16string(service_name);

		auto reg_path = win::allocate_unicode_string(space, reg_path_str, "RegistryPath",
			prot_rw | prot_supervisor);
		reg_path.monitor();

		{
			_DRIVER_EXTENSION extension{};
			extension.DriverObject = reinterpret_cast<_DRIVER_OBJECT*>(
				static_cast<std::uintptr_t>(body));
			extension.Count = 1;
			extension.ServiceKeyName = reg_path.read();
			space.write_mem(extension_addr, &extension, sizeof(extension));
		}

		
		
		{
			const auto key = reg.create_key(win_registry::normalize_path(reg_path_str));
			const auto image = std::string(system32_dir_narrow) + std::string(mod.name);

			key->set_string("ImagePath", image);
			key->set_string("DisplayName", std::string(mod.name));
			key->set_dword("Type", service_kernel_driver);
			key->set_dword("Start", service_demand_start);
			key->set_dword("ErrorControl", service_error_normal);

			
			
			static_cast<void>(reg.create_key(
				win_registry::normalize_path(reg_path_str) + "/instances"));
		}

		
		
		
		{
			const auto root_image = std::string(root_dir_narrow) + std::string(mod.name);
			const auto driver_image = std::string(drivers_dir_narrow) + std::string(mod.name);

			if (!fs.exists(driver_image) && fs.exists(root_image))
				static_cast<void>(fs.link(root_image, driver_image));
			else if (fs.exists(driver_image) && !fs.exists(root_image))
				static_cast<void>(fs.link(driver_image, root_image));
			else if (!fs.exists(driver_image) && !fs.exists(root_image))
			{
				LOG_WARN("{} is not in the guest filesystem, so a driver that opens its own "
					"image from System32\\drivers will not find it", mod.name);
			}
		}

		LOG_INFO("driver object for {} at 0x{:X} (section=0x{:X}, registry path at 0x{:X})",
			mod.name, obj.address(), ldr_entry(mod.addr), reg_path.address());

		return { std::move(obj), std::move(reg_path) };
	}

	
	
	
	
	addr_t missing_import_stub(const std::string_view module, const std::string_view symbol)
	{
		const auto label = std::format("{}!{}", module, symbol);
		std::scoped_lock lock(stub_mtx_);

		if (const auto it = stub_addrs_.find(label); it != stub_addrs_.end())
			return it->second;

		if (!stub_page_)
		{
			auto& space = kernel_space();
			const auto page = space.alloc(0x1000, prot_rw | prot_exec | prot_supervisor);

			if (!page)
				return 0;

			const std::vector<std::uint8_t> bytes(0x1000, 0xC3);
			space.write_mem(page, bytes.data(), bytes.size());

			emu_->hook_code(page, page + bytes.size() - 1,
				[this](vcpu& cpu, const addr_t addr, std::size_t)
				{
					std::string name;
					{
						std::scoped_lock l(stub_mtx_);

						if (const auto it = stub_names_.find(addr); it != stub_names_.end())
							name = it->second;
					}

					const auto a = cpu.emu()->arch();
					const auto caller = format_caller(cpu, a->peek_ret_addr(cpu));
					const auto args = format_call_args(cpu);

					THREAD_LOG_WARN("unimplemented {} called from {} ({}) -> returning 0",
						name, caller, args);

					note_unimplemented_call(name, caller);

					if (const auto conv = cpu.emu()->call_conv())
						conv->ret(cpu, std::uint64_t{0});

					cpu.set_pc(a->ret_addr(cpu));
				});

			stub_page_ = page;
		}

		if (stub_next_ >= 0x1000)
			return 0;

		const auto stub = stub_page_ + stub_next_++;
		stub_names_[stub] = label;
		stub_addrs_[label] = stub;
		return stub;
	}

	
	
	
	[[nodiscard]] addr_t create_stub_device(const std::string_view name)
	{
		auto& space = kernel_space();

		auto host = std::make_shared<device_host>();
		host->name = std::string(name);

		const auto body_size = sizeof(_DEVICE_OBJECT) + 0x100;
		const std::vector<std::uint8_t> body(body_size, 0);
		const auto addr = objs.create_object(0, body.data(), body.size(),
			std::move(host), prot_rw | prot_supervisor);

		if (!addr)
			return 0;

		_DEVICE_OBJECT device{};
		device.Type = io_type_device;
		device.Size = static_cast<unsigned short>(body_size);
		device.ReferenceCount = 1;
		device.DeviceType = 0x22;
		device.StackSize = 1;
		device.DeviceExtension = guest_ptr<void>(addr + sizeof(_DEVICE_OBJECT));

		emu_object<_DEVICE_OBJECT>(space, addr).write(device);
		register_device(name, addr);
		return addr;
	}

	void register_device(const std::string_view name, const addr_t device)
	{
		if (!name.empty() && device)
			objs.register_named_object(object_namespace_key(name), device);
	}

	
	
	void register_device_link(const std::string_view link, const std::string_view target)
	{
		if (link.empty() || target.empty())
			return;

		auto host = std::make_shared<symbolic_link_host>();
		host->target = std::string(target);

		const std::uint8_t placeholder[sizeof(addr_t)] = {};
		const auto addr = objs.create_object(0, placeholder, sizeof(placeholder),
			std::move(host), prot_rw | prot_supervisor);

		if (addr)
			objs.register_named_object(object_namespace_key(link), addr);
		else
			LOG_ERR("out of memory for the symbolic link '{}'", link);
	}

	void unregister_device_name(const std::string_view name)
	{
		if (!name.empty())
			objs.unregister_named_object(object_namespace_key(name));
	}

	
	
	
	[[nodiscard]] addr_t find_device(const std::string_view path)
	{
		auto name = object_namespace_key(path);

		for (int depth = 0; depth < 8; ++depth)
		{
			const auto addr = objs.lookup_named_object(name);

			
			
			if (!addr || objs.get_object<device_host>(addr))
				return addr;

			const auto link = objs.get_object<symbolic_link_host>(addr);

			if (!link)
				return 0;

			name = object_namespace_key(link->target);
		}

		LOG_WARN("device link '{}' resolves in a circle", path);

		return 0;
	}

	
	
	static constexpr std::size_t ki_processor_block_max = processor_group_size;

	
	win_per_cpu& init_per_cpu(vcpu& cpu)
	{
		auto& space = kernel_space();

		auto& pcpu = per_cpu_.emplace_back(space, static_cast<std::uint32_t>(cpu.id()),
			non_paged_pool_lock);

		kuser_shared_data.field(&_KUSER_SHARED_DATA::ActiveProcessorCount)
			.write(static_cast<std::uint32_t>(per_cpu_.size()));

		
		if (late_globals.ki_processor_block && cpu.id() < ki_processor_block_max)
		{
			const auto slot = late_globals.ki_processor_block + cpu.id() * sizeof(addr_t);

			space.write_mem<addr_t>(slot, pcpu.prcb());

			LOG_INFO("KiProcessorBlock[{}] at 0x{:X} = 0x{:X} (read back 0x{:X})",
				cpu.id(), slot, pcpu.prcb(), space.read_mem<addr_t>(slot));
		}

		return pcpu;
	}

	win_per_cpu* per_cpu(const std::size_t cpu_id)
	{
		return cpu_id < per_cpu_.size() ? &per_cpu_[cpu_id] : nullptr;
	}

	
	
	std::shared_ptr<process> create_process(std::string_view name) override;

private:
	windows_emulator* emulator_ = nullptr;

	[[nodiscard]] win_handle_table::handle_t open_console()
	{
		auto host = std::make_shared<file_host>();
		host->console = true;
		host->path = "\\Device\\ConDrv";

		const std::uint8_t body[sizeof(addr_t)] = {};
		const auto addr = objs.create_object(0, body, sizeof(body),
			std::move(host), prot_rw | prot_supervisor);

		if (!addr)
			return 0;

		return sys_proc->handle_table().create_handle(addr, 0);
	}

	
	std::deque<win_per_cpu> per_cpu_;

	std::mutex stub_mtx_;
	addr_t stub_page_ = 0;
	std::size_t stub_next_ = 0;
	std::unordered_map<std::string, addr_t> stub_addrs_;
	std::unordered_map<addr_t, std::string> stub_names_;

	std::unordered_map<addr_t, addr_t> ldr_entries_;

	emu_object<_EPROCESS> insert_process(addr_space& space, process::id_type id,
		std::string_view name, addr_t peb_address = 0)
	{
		_EPROCESS ep{};
		ep.UniqueProcessId = reinterpret_cast<void*>(static_cast<std::uintptr_t>(id));
		ep.Peb = reinterpret_cast<_PEB*>(static_cast<std::uintptr_t>(peb_address));
		std::memcpy(ep.ImageFileName, name.data(), std::min(name.size(), sizeof(ep.ImageFileName)));

		std::scoped_lock lock(list_mtx_);
		auto obj = active_process_list.push_back(ep);
		objs.register_object(obj.address(), {});

		kprocess_thread_list(space, obj.address(),
			std::format("KPROCESS.ThreadListHead[pid={}]", id), true).init();
		eprocess_thread_list(space, obj.address(),
			std::format("EPROCESS.ThreadListHead[pid={}]", id), true).init();

		return obj;
	}

	void seed_process_list(addr_space& space)
	{
		static constexpr std::string_view names[] = {
			"Registry",       "smss.exe",       "csrss.exe",      "wininit.exe",
			"csrss.exe",      "winlogon.exe",   "services.exe",   "lsass.exe",
			"svchost.exe",    "svchost.exe",    "svchost.exe",    "svchost.exe",
			"svchost.exe",    "svchost.exe",    "svchost.exe",    "svchost.exe",
			"fontdrvhost.ex", "fontdrvhost.ex", "dwm.exe",        "svchost.exe",
			"svchost.exe",    "svchost.exe",    "svchost.exe",    "svchost.exe",
			"svchost.exe",    "svchost.exe",    "WmiPrvSE.exe",   "spoolsv.exe",
			"MsMpEng.exe",    "NisSrv.exe",     "SearchIndexer.", "explorer.exe",
			"RuntimeBroker.", "sihost.exe",     "taskhostw.exe",  "ctfmon.exe",
			"conhost.exe",    "dllhost.exe",    "SearchHost.exe", "StartMenuExper",
		};

		for (const auto name : names)
			create_dummy_process(space, name);

		LOG_INFO("PsActiveProcessHead: seeded {} process(es) behind System",
			std::size(names));
	}

};

class windows_emulator : public os_emulator
{
public:
	explicit windows_emulator(std::shared_ptr<class emu> emu)
		: os_emulator(std::move(emu)), kernel_(emu_)
	{
		kernel_.sys_proc->set_scheduler(&scheduler_);
		kernel_.sys_proc->set_emulator(this);
		kernel_.set_emulator(this);
		excp_ = std::make_shared<win::win_exception>(kernel_);

		emu_->hook_insn(0, std::numeric_limits<addr_t>::max(), hook_insn_t::syscall,
			[this](vcpu& cpu) { return kernel_.dispatch_syscall(cpu); });
	}

	void create_vcpus(const std::size_t count) override
	{
		os_emulator::create_vcpus(count);
		kernel_.publish_processor_count(cpus().size());
	}

	win_kernel_state& kernel() { return kernel_; }

	[[nodiscard]] win_per_cpu* per_cpu(const vcpu& cpu) { return kernel_.per_cpu(cpu.id()); }

	
	
	
	virtual void prepare_addr_space(::addr_space&) {}

	
	virtual void set_pcr(vcpu&, addr_t) {}

	
	virtual void set_hw_irql(vcpu&, irql_t) {}

	
	virtual void capture_context(const reg_view& regs, emu_object<_CONTEXT> out,
		context_flags flags) = 0;

	static constexpr context_flags context_all{ ~0u };

	virtual void apply_context(const reg_view& regs, emu_object<_CONTEXT> in) = 0;

	
	irql_t set_irql(vcpu& cpu, const irql_t irql)
	{
		const auto* pcpu = per_cpu(cpu);

		if (!pcpu)
			return passive_level;

		const auto old = pcpu->irql();
		pcpu->set_irql(irql);
		set_hw_irql(cpu, irql);

		return old;
	}

	[[nodiscard]] irql_t irql(vcpu& cpu)
	{
		const auto* pcpu = per_cpu(cpu);
		return pcpu ? pcpu->irql() : passive_level;
	}

	std::shared_ptr<thread> create_kernel_thread(vcpu& cpu, const addr_t start_addr) override
	{
		return kernel_.sys_proc->create_thread(cpu, start_addr);
	}

	
	virtual bool emulate_privileged_insn(vcpu&) { return false; }

	virtual void init_thread_teb(thread&, vcpu&, addr_t) {}

	virtual void setup_loader_frame(thread&, vcpu&, addr_t, addr_t, addr_t) {}

	
	
	
	
	std::shared_ptr<thread> create_user_thread(vcpu& cpu, win_user_proc& proc,
		const addr_t start_addr, const addr_t argument, const std::size_t stack_size,
		const bool suspended)
	{
		const auto ntdll = proc.find_module(ntdll_name);

		if (!ntdll)
		{
			LOG_ERR("{} is not mapped in pid={}, so it has no loader to start a thread in",
				ntdll_name, proc.id());
			return {};
		}

		const auto ldr_init = ntdll->find_symbol(loader_thread_startup);

		if (!ldr_init)
		{
			LOG_ERR("{}!{} not found", ntdll_name, loader_thread_startup);
			return {};
		}

		auto t = proc.create_suspended_thread(cpu, *ldr_init, {}, stack_size);

		if (!t)
			return {};

		setup_loader_frame(*t, cpu, start_addr, ntdll->addr, argument);

		
		
		if (suspended)
			std::static_pointer_cast<win_thread>(t)->suspend();

		t->start();

		return t;
	}

	
	virtual bool setup_exception_frame(vcpu&, addr_t, const win::exception_info&) { return false; }

	
	
	virtual void set_kernel_mode(vcpu&, bool) {}

	
	
	
	
	irp_result dispatch_irp(vcpu& cpu, const irp_request& req)
	{
		auto& space = *cpu.curr_addr_space();

		const auto device = kernel_.objs.get_object<device_host>(req.device_object);

		if (!device)
		{
			LOG_ERR("irp: 0x{:X} is not a device object", req.device_object);
			return { STATUS_INVALID_PARAMETER, 0 };
		}

		if (!device->driver_object)
		{
			LOG_INFO("irp: stub device '{}' completes major 0x{:X} here -> success",
				device->name, req.major);
			return { STATUS_SUCCESS, 0 };
		}

		const auto routine = space.read_mem<addr_t>(device->driver_object
			+ offsetof(_DRIVER_OBJECT, MajorFunction) + req.major * sizeof(addr_t));

		if (!routine)
		{
			LOG_WARN("irp: driver 0x{:X} has no handler for major 0x{:X}",
				device->driver_object, req.major);
			return { STATUS_INVALID_DEVICE_REQUEST, 0 };
		}

		const bool is_control = req.major == irp_mj_device_control;
		const auto method = is_control ? control_code_method(req.control_code) : method_buffered;

		
		
		const bool copies_out = is_control && method == method_buffered;
		const bool copies_in = is_control && method != method_neither;
		const bool needs_mdl = is_control
			&& (method == method_in_direct || method == method_out_direct);

		const pool_block buffer(kernel_.pool,
			copies_in ? std::max(req.input_length, copies_out ? req.output_length : 0u) : 0,
			irp_pool_tag);

		const pool_block mdl(kernel_.pool,
			needs_mdl && req.output_buffer ? mdl_size(req.output_buffer, req.output_length) : 0,
			pool_tag("Mdl "));

		const pool_block request(kernel_.pool,
			sizeof(_IRP) + irp_stack_count * sizeof(_IO_STACK_LOCATION), irp_pool_tag);

		if (!request.addr() || (copies_in && req.input_length && !buffer.addr()))
		{
			LOG_ERR("irp: out of pool for a {} byte request", req.input_length);
			return { STATUS_INSUFFICIENT_RESOURCES, 0 };
		}

		if (copies_in)
			copy_guest(space, buffer.addr(), req.input_buffer, req.input_length);

		
		
		
		if (mdl.addr())
		{
			mdl_t m{};
			m.size = static_cast<std::int16_t>(mdl_size(req.output_buffer, req.output_length));
			m.mdl_flags = mdl_mapped_to_system_va | mdl_pages_locked;
			m.start_va = mdl_page_base(req.output_buffer);
			m.byte_offset = static_cast<std::uint32_t>(mdl_page_offset(req.output_buffer));
			m.byte_count = req.output_length;
			m.mapped_system_va = req.output_buffer;

			emu_object<mdl_t>(space, mdl.addr()).write(m);
		}

		const auto irp = request.addr();
		const auto stack_addr = irp + sizeof(_IRP);
		const auto ptr = [](const addr_t a) { return static_cast<std::uintptr_t>(a); };

		_IRP body{};
		body.Type = io_type_irp;
		body.Size = static_cast<unsigned short>(sizeof(_IRP) + sizeof(_IO_STACK_LOCATION));
		body.StackCount = static_cast<char>(irp_stack_count);
		body.CurrentLocation = static_cast<char>(irp_stack_count);
		body.RequestorMode = static_cast<char>(UserMode);
		body.Flags = copies_in
			? irp_buffered_io | irp_deallocate_buffer
				| (req.input_length ? irp_input_operation : 0u)
			: 0u;
		body.MdlAddress = reinterpret_cast<_MDL*>(ptr(mdl.addr()));
		body.AssociatedIrp.SystemBuffer = reinterpret_cast<void*>(ptr(buffer.addr()));
		body.UserBuffer = reinterpret_cast<void*>(ptr(copies_out ? 0 : req.output_buffer));
		body.Tail.Overlay.CurrentStackLocation =
			reinterpret_cast<_IO_STACK_LOCATION*>(ptr(stack_addr));

		_IO_STACK_LOCATION stack{};
		stack.MajorFunction = req.major;
		stack.DeviceObject = reinterpret_cast<_DEVICE_OBJECT*>(ptr(req.device_object));
		stack.FileObject = reinterpret_cast<_FILE_OBJECT*>(ptr(req.file_object));

		if (is_control)
		{
			auto& params = stack.Parameters.DeviceIoControl;
			params.IoControlCode = req.control_code;
			params.InputBufferLength = req.input_length;
			params.OutputBufferLength = req.output_length;
			params.Type3InputBuffer = reinterpret_cast<void*>(
				ptr(method == method_neither ? req.input_buffer : 0));
		}

		emu_object<_IRP>(space, irp).write(body);
		emu_object<_IO_STACK_LOCATION>(space, stack_addr).write(stack);

		
		
		set_kernel_mode(cpu, true);
		kernel_.calls.call(cpu, routine, { { req.device_object, irp } });
		set_kernel_mode(cpu, false);

		const emu_object<_IRP> done(space, irp);
		const auto io_status = done.field(&_IRP::IoStatus).read();

		irp_result result{ static_cast<NTSTATUS>(io_status.Status),
			static_cast<std::uint64_t>(io_status.Information) };

		
		
		const bool completed =
			done.field(&_IRP::CurrentLocation).read() > done.field(&_IRP::StackCount).read();

		
		
		
		if (!completed)
		{
			LOG_WARN("irp 0x{:X}: driver 0x{:X} returned 0x{:X} without completing the request",
				irp, device->driver_object, result.status);

			return { result.status == STATUS_SUCCESS ? STATUS_PENDING : result.status, 0 };
		}

		
		if (copies_out)
			copy_guest(space, req.output_buffer, buffer.addr(),
				std::min<std::uint64_t>(result.information, req.output_length));

		return result;
	}

	struct user_process_args
	{
		std::shared_ptr<win_user_proc> proc;
		std::shared_ptr<proc_module> image;
		std::shared_ptr<thread> thread;
	};

	
	user_process_args create_user_process(vcpu& cpu, const std::string_view exe_name)
	{
		auto proc = std::dynamic_pointer_cast<win_user_proc>(
			kernel_.create_process(exe_name));

		if (!proc)
		{
			LOG_ERR("failed to create a process for {}", exe_name);
			return {};
		}

		proc->set_scheduler(&scheduler_);

		const auto ntdll = proc->find_module(ntdll_name);

		if (!ntdll)
		{
			LOG_ERR("{} is not in {}, so no user process can start",
				ntdll_name, target::guest_fs_dir);
			return {};
		}

		const auto image = proc->load_module(exe_name, false);

		if (!image)
		{
			LOG_ERR("{} is not in {}", exe_name, target::guest_fs_dir);
			return {};
		}

		proc->set_image_base(image->addr);

		const auto ldr_init = ntdll->find_symbol(loader_thread_startup);

		if (!ldr_init)
		{
			LOG_ERR("{}!{} not found", ntdll_name, loader_thread_startup);
			return {};
		}

		auto t = proc->create_suspended_thread(cpu, *ldr_init);

		if (!t)
			return {};

		setup_loader_frame(*t, cpu, image->entry_point, ntdll->addr, 0);
		t->start();

		LOG_INFO("user process {} (pid={}): image at 0x{:X}, entry 0x{:X}, loader at 0x{:X}",
			exe_name, proc->id(), image->addr, image->entry_point, *ldr_init);

		return { std::move(proc), image, std::move(t) };
	}

private:
	win_kernel_state kernel_;
};

inline std::shared_ptr<process> win_kernel_state::create_process(const std::string_view name)
{
	std::unique_lock lock(proc_mtx_);
	const auto id = objs.allocate_id();
	auto& kspace = *emu_->default_addr_space();
	const auto kusd_pa = *kspace.mmu_->virt_to_phys(kspace, kuser_shared_data_kernel_va);
	auto space = emu_->mem()->create_addr_space();

	
	
	
	
	if (emulator_)
		emulator_->prepare_addr_space(*space);

	auto proc = std::make_shared<win_user_proc>(id, std::move(space), objs, fs,
		kusd_pa, name, emu_->cpus().size());
	proc->set_emulator(emulator_);
	processes[id] = proc;

	if (active_process_list.address())
	{
		const auto eproc = insert_process(*emu_->default_addr_space(), id, name,
			proc->peb().address());
		proc->set_eprocess(eproc);
	}

	const auto console = open_console();
	proc->set_std_handles(console, console, console);

	return proc;
}
