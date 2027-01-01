#include "target.hpp"
#include "kernel/map.hpp"
#include "kernel/win/win_kernel.hpp"
#include "emu/calling_conv.hpp"
#include "util/log.hpp"
#include "util/string.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include "emu/guest_emu.hpp"

#if defined(KERNEMUL_ARCH_ARM64)
	#include "kernel/win/arm64_win.hpp"
	#include "emu/arm64/mmu.hpp"
	#include "emu/arm64/calling_conv.hpp"

	namespace guest
	{
		using mmu          = arm64::mmu;
		using calling_conv = arm64_win_conv;
		using win_emulator = arm64_win_emulator;
	}
#else
	#include "kernel/win/x86_win.hpp"
	#include "emu/x86/mmu.hpp"
	#include "emu/x86/calling_conv.hpp"

	namespace guest
	{
		using mmu          = x86::mmu;
		using calling_conv = x86_win_conv;
		using win_emulator = x86_win_emulator;
	}
#endif

namespace
{

struct guest_image
{
	std::string name;
	bool driver = false;

	std::shared_ptr<thread> entry;
};

void print_usage()
{
	LOG_INFO("usage: kernemul [options] [image...]");
	LOG_INFO("examples:");
	LOG_INFO("  kernemul test_driver.sys");
	LOG_INFO("  kernemul test_printf.exe test_seh.exe");
	LOG_INFO("  kernemul test_driver.sys test_user.exe");
	LOG_INFO("options:");
	LOG_INFO("  --stop-on-return  stop as soon as every driver entry thread has returned");
	LOG_INFO("  --timeout-ms N    stop after N milliseconds even if threads are still running");
	LOG_INFO("  --selftest-rbtree run the RtlRbInsertNodeEx/RtlRbRemoveNode self-test and exit");
}

std::shared_ptr<thread> setup_driver(guest::win_emulator& win,
	const std::shared_ptr<guest::calling_conv>& conv, vcpu& cpu, const std::string& name)
{
	auto& kernel = win.kernel();
	auto& proc = *kernel.sys_proc;

	const auto driver = krnl::map_img(proc, std::string(target::guest_fs_dir) + name, true);

	if (!driver)
	{
		LOG_ERR("failed to map {}", name);
		return {};
	}

	
	
	
	static std::unordered_set<addr_t> started_boot_drivers;

	for (const std::string_view boot_name : { "mup.sys", "msrpc.sys", "netio.sys", "wpprecorder.sys",
		"wdfldr.sys", "storport.sys", "hidclass.sys", "classpnp.sys", "ks.sys",
		"usbport.sys", "portcls.sys", "pciidex.sys", "ataport.sys", "fwpkclnt.sys",
		"dxgkrnl.sys" })
	{
		const auto boot = proc.find_module(boot_name);

		if (!boot || boot->addr == driver->addr || !started_boot_drivers.insert(boot->addr).second)
			continue;

		const auto boot_service = widen_string(
			std::string(boot_name.substr(0, boot_name.find('.'))));
		const auto boot_args = kernel.create_driver(*boot, boot_service);
		auto dll_init = boot->find_export("DllInitialize");

		if (boot_name == "mup.sys")
			dll_init.reset();
		const auto boot_entry = win.create_kernel_thread(cpu,
			dll_init.value_or(boot->entry_point));

		if (!boot_entry)
			continue;

		
		
		conv->set_arg(cpu, *boot_entry, 0, dll_init
			? boot_args.registry_path.address() : boot_args.driver_object.address());
		conv->set_arg(cpu, *boot_entry, 1, boot_args.registry_path.address());

		LOG_INFO("starting {} before {}", boot->name, name);
		win.run_all();
	}

	
	
	const auto file = std::filesystem::path(name).filename().string();
	const auto service = widen_string(file.substr(0, file.find('.')));

	const auto args = kernel.create_driver(*driver, service);

	/**
	 * Crash dump drivers are not normal drivers: their DriverEntry expects a
	 * PDUMP_INITIALIZATION_CONTEXT from the dump stack in RDX. Loading them with
	 * the regular (DriverObject, RegistryPath) contract makes them fault, and no
	 * dump is running here, so they return STATUS_SUCCESS without running it.
	 */
	static constexpr std::string_view crash_dump_drivers[] = {
		"diskdump.sys", "dumpata.sys", "dumpsd.sys", "dumpsdport.sys" };

	if (std::ranges::find(crash_dump_drivers, ascii_lower(file)) != std::end(crash_dump_drivers))
	{
		LOG_INFO("{} is a crash dump driver and needs a dump context, so its DriverEntry is skipped", name);

		auto entry = win.create_kernel_thread(cpu, driver->entry_point);

		if (!entry)
		{
			LOG_ERR("failed to create a thread for {}", name);
			return {};
		}

		conv->set_ret(cpu, *entry, STATUS_SUCCESS);
		entry->finish();
		return entry;
	}

	auto dll_init = driver->entry_point == driver->addr
		? driver->find_export("DllInitialize") : std::nullopt;

	if (!dll_init)
	{
		const auto drv_entry = driver->find_export("DriverEntry");

		/**
		 * Some kernel DLLs (winhv.sys, winhvr.sys) export DriverEntry as a
		 * one-byte int3 trap. GsDriverEntry calls it and stops the machine.
		 * They are initialized through their DllInitialize export instead.
		 */
		if (drv_entry && *drv_entry >= driver->addr
			&& *drv_entry - driver->addr < driver->image.size()
			&& driver->image[*drv_entry - driver->addr] == 0xCC)
			dll_init = driver->find_export("DllInitialize");
	}

	const auto entry = win.create_kernel_thread(cpu,
		dll_init.value_or(driver->entry_point));

	if (!entry)
	{
		LOG_ERR("failed to create a thread for {}", name);
		return {};
	}

	if (dll_init)
		LOG_INFO("{} has no usable DriverEntry, so its DllInitialize export runs instead", name);

	conv->set_arg(cpu, *entry, 0, dll_init
		? args.registry_path.address() : args.driver_object.address());
	conv->set_arg(cpu, *entry, 1, args.registry_path.address());

	return entry;
}

bool setup_user_process(guest::win_emulator& win, vcpu& cpu, const std::string& name)
{
	const auto app = win.create_user_process(cpu, name);

	if (!app.thread)
	{
		LOG_ERR("failed to create a process for {}", name);
		return false;
	}

	return true;
}

bool run_rbtree_selftest(guest::win_emulator& win, guest::calling_conv& conv, vcpu& cpu)
{
	auto& kernel = win.kernel();
	const auto nt = kernel.sys_proc->find_module("ntoskrnl.exe");

	if (!nt)
	{
		LOG_ERR("selftest: ntoskrnl.exe is not mapped");
		return false;
	}

	const auto insert_sym = nt->find_symbol("RtlRbInsertNodeEx");
	const auto remove_sym = nt->find_symbol("RtlRbRemoveNode");

	if (!insert_sym || !remove_sym)
	{
		LOG_ERR("selftest: RtlRbInsertNodeEx or RtlRbRemoveNode has no symbol");
		return false;
	}

	const auto* const insert_fn = kernel.find_redirect(*insert_sym);
	const auto* const remove_fn = kernel.find_redirect(*remove_sym);

	if (!insert_fn || !remove_fn)
	{
		LOG_ERR("selftest: RtlRbInsertNodeEx or RtlRbRemoveNode has no redirect");
		return false;
	}

	auto space = win.emu().default_addr_space();

	constexpr std::size_t node_count = 64;
	constexpr addr_t node_stride = 0x20;
	constexpr addr_t left_off = 0x0;
	constexpr addr_t right_off = 0x8;
	constexpr addr_t parent_off = 0x10;
	constexpr addr_t key_off = 0x18;

	const addr_t tree = space->alloc(0x1000, prot_rw | prot_supervisor);
	const addr_t nodes = space->alloc(0x2000, prot_rw | prot_supervisor);

	const auto rd = [&space](const addr_t a)
	{
		return space->read_mem<std::uint64_t>(a);
	};

	const auto wr = [&space](const addr_t a, const std::uint64_t v)
	{
		space->write_mem<std::uint64_t>(a, v);
	};

	const auto node_at = [&](const std::size_t i)
	{
		return nodes + i * node_stride;
	};

	const auto is_red = [&rd](const addr_t n)
	{
		return (rd(n + parent_off) & 1) != 0;
	};

	const auto call_insert = [&](const addr_t parent, const bool right, const addr_t node)
	{
		conv.write_arg(cpu, 0, tree);
		conv.write_arg(cpu, 1, parent);
		conv.write_arg(cpu, 2, right ? 1 : 0);
		conv.write_arg(cpu, 3, node);
		(*insert_fn)(cpu);
	};

	const auto call_remove = [&](const addr_t node)
	{
		conv.write_arg(cpu, 0, tree);
		conv.write_arg(cpu, 1, node);
		(*remove_fn)(cpu);
	};

	const auto insert_key = [&](const addr_t node, const std::uint64_t key)
	{
		wr(node + key_off, key);

		addr_t parent = 0;
		addr_t cur = static_cast<addr_t>(rd(tree));
		bool right = false;

		while (cur)
		{
			parent = cur;

			if (key < rd(cur + key_off))
			{
				cur = static_cast<addr_t>(rd(cur + left_off));
				right = false;
			}
			else
			{
				cur = static_cast<addr_t>(rd(cur + right_off));
				right = true;
			}
		}

		call_insert(parent, right, node);
	};

	const auto validate = [&](const std::size_t expected, const char* const stage)
	{
		std::vector<std::uint64_t> keys;

		std::function<int(addr_t, addr_t)> walk = [&](const addr_t n, const addr_t parent) -> int
		{
			if (!n)
				return 1;

			if (static_cast<addr_t>(rd(n + parent_off) & ~addr_t(3)) != parent)
				return -1;

			const auto left = static_cast<addr_t>(rd(n + left_off));
			const auto right = static_cast<addr_t>(rd(n + right_off));

			if (is_red(n) && ((left && is_red(left)) || (right && is_red(right))))
				return -1;

			const int lh = walk(left, n);

			if (lh < 0)
				return -1;

			keys.push_back(rd(n + key_off));

			const int rh = walk(right, n);

			if (rh < 0 || lh != rh)
				return -1;

			return lh + (is_red(n) ? 0 : 1);
		};

		const auto root = static_cast<addr_t>(rd(tree));
		const auto min = static_cast<addr_t>(rd(tree + 0x8));

		if (!root)
		{
			if (expected != 0 || min != 0)
			{
				LOG_ERR("selftest[{}]: empty tree has root=0 min=0x{:X} expected=0",
					stage, min);
				return false;
			}

			return true;
		}

		if (static_cast<addr_t>(rd(root + parent_off) & ~addr_t(3)) != 0 || is_red(root))
		{
			LOG_ERR("selftest[{}]: root 0x{:X} has a parent or is red", stage, root);
			return false;
		}

		if (walk(root, 0) < 0)
		{
			LOG_ERR("selftest[{}]: parent, color or black-height invariant is broken", stage);
			return false;
		}

		if (keys.size() != expected)
		{
			LOG_ERR("selftest[{}]: tree has {} nodes, expected {}", stage, keys.size(), expected);
			return false;
		}

		for (std::size_t i = 1; i < keys.size(); ++i)
		{
			if (keys[i] <= keys[i - 1])
			{
				LOG_ERR("selftest[{}]: keys are out of order at {} (0x{:X} after 0x{:X})",
					stage, i, keys[i], keys[i - 1]);
				return false;
			}
		}

		addr_t leftmost = root;

		while (rd(leftmost + left_off))
			leftmost = static_cast<addr_t>(rd(leftmost + left_off));

		if (min != leftmost)
		{
			LOG_ERR("selftest[{}]: Min is 0x{:X}, leftmost is 0x{:X}", stage, min, leftmost);
			return false;
		}

		return true;
	};

	for (std::size_t i = 0; i < node_count; ++i)
		insert_key(node_at(i), (i * 37) % node_count);

	if (!validate(node_count, "after insert"))
		return false;

	bool removed[node_count] = {};

	for (std::size_t i = 0; i < node_count / 2; ++i)
	{
		const auto key = (i * 23) % node_count;

		if (removed[key])
			continue;

		removed[key] = true;

		for (std::size_t n = 0; n < node_count; ++n)
		{
			if (rd(node_at(n) + key_off) == key)
			{
				call_remove(node_at(n));
				break;
			}
		}
	}

	if (!validate(node_count / 2, "after half remove"))
		return false;

	for (std::size_t key = 0; key < node_count; ++key)
	{
		if (removed[key])
			continue;

		removed[key] = true;

		for (std::size_t n = 0; n < node_count; ++n)
		{
			if (rd(node_at(n) + key_off) == key)
			{
				call_remove(node_at(n));
				break;
			}
		}
	}

	if (!validate(0, "after remove all"))
		return false;

	LOG_INFO("selftest: {} inserts, {} removes, all tree checks passed",
		node_count, node_count);
	return true;
}

}

int main(const int argc, const char* const* const argv)
{
	LOG_INFO("kernemul targeting {}", target::name);

	std::vector<std::string> names;
	bool stop_on_return = false;
	bool selftest_rbtree = false;
	std::optional<std::chrono::milliseconds> timeout;

	for (int i = 1; i < argc; ++i)
	{
		const std::string_view arg = argv[i];

		if (arg == "--stop-on-return")
			stop_on_return = true;
		else if (arg == "--selftest-rbtree")
			selftest_rbtree = true;
		else if (arg == "--timeout-ms" && i + 1 < argc)
			timeout = std::chrono::milliseconds(std::stoull(argv[++i]));
		else if (arg == "--help" || arg == "-h")
		{
			print_usage();
			return 0;
		}
		else
			names.emplace_back(arg);
	}

	if (names.empty() && !selftest_rbtree)
	{
		print_usage();
		return 1;
	}

	std::vector<guest_image> images;
	images.reserve(names.size());

	for (auto& name : names)
	{
		if (!std::filesystem::exists(std::string(target::guest_fs_dir) + name))
		{
			LOG_ERR("{} is not in {}", name, target::guest_fs_dir);
			return 1;
		}

		
		
		const bool driver = ascii_lower(name).ends_with(".sys");

		images.push_back({ std::move(name), driver, {} });
	}

	auto mem = std::make_shared<guest::mmu>();
	auto conv = std::make_shared<guest::calling_conv>();
	auto e = make_guest_emu(mem, conv);

	guest::win_emulator win(e);

	win.create_vcpus(vcpu_count);

	const auto cpu = win.cpus().front();

	set_log_cpu(cpu.get());

	if (selftest_rbtree)
	{
		const bool ok = run_rbtree_selftest(win, *conv, *cpu);
		LOG_INFO("selftest rbtree: {}", ok ? "PASS" : "FAIL");
		return ok ? 0 : 1;
	}

	for (auto& image : images)
	{
		if (image.driver)
		{
			image.entry = setup_driver(win, conv, *cpu, image.name);

			if (!image.entry)
				return 1;
		}
		else if (!setup_user_process(win, *cpu, image.name))
		{
			return 1;
		}
	}

	const auto started = std::chrono::steady_clock::now();
	bool timed_out = false;

	
	
	const bool wait_for_entry = stop_on_return && std::all_of(images.begin(), images.end(),
		[](const guest_image& image) { return image.driver; });

	win.run_all(os_emulator::default_thread_runtime, [&]
	{
		if (timeout && std::chrono::steady_clock::now() - started >= *timeout)
		{
			timed_out = true;
			return true;
		}

		return wait_for_entry && std::all_of(images.begin(), images.end(),
			[](const guest_image& image) { return image.entry && image.entry->is_finished(); });
	});

	if (timed_out)
		LOG_INFO("run stopped: timeout after {} ms",
			std::chrono::duration_cast<std::chrono::milliseconds>(
				std::chrono::steady_clock::now() - started).count());

	for (const auto& image : images)
	{
		if (image.entry)
		{
			if (image.entry->is_finished())
				LOG_INFO("{} returned, status=0x{:X}", image.name,
					conv->read_ret(*cpu, *image.entry));
			else
				LOG_INFO("{} still running when the run stopped", image.name);
		}
		else
			LOG_INFO("{} finished", image.name);
	}

	if (const auto missing = win.kernel().unimplemented_count())
	{
		LOG_WARN("{} unimplemented function(s) called and stubbed with 0:{}",
			missing, win.kernel().unimplemented_summary());
	}

	return 0;
}
