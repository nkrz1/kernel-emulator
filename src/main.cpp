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
		"usbport.sys", "portcls.sys", "pciidex.sys", "ataport.sys", "fwpkclnt.sys" })
	{
		const auto boot = proc.find_module(boot_name);

		if (!boot || !started_boot_drivers.insert(boot->addr).second)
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

	const auto entry = win.create_kernel_thread(cpu, driver->entry_point);

	if (!entry)
	{
		LOG_ERR("failed to create a thread for {}", name);
		return {};
	}

	conv->set_arg(cpu, *entry, 0, args.driver_object.address());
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

}

int main(const int argc, const char* const* const argv)
{
	LOG_INFO("kernemul targeting {}", target::name);

	std::vector<std::string> names;
	bool stop_on_return = false;
	std::optional<std::chrono::milliseconds> timeout;

	for (int i = 1; i < argc; ++i)
	{
		const std::string_view arg = argv[i];

		if (arg == "--stop-on-return")
			stop_on_return = true;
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

	if (names.empty())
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
