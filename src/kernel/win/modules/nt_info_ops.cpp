#include "nt_info_ops.hpp"
#include "../win_kernel.hpp"
#include "../process.hpp"
#include "../thread.hpp"
#include "../status.hpp"
#include "../types.hpp"
#include "../../../util/log.hpp"
#include "../../../util/string.hpp"
#include <chrono>
#include <random>

namespace
{


constexpr std::int64_t perf_frequency = 10'000'000;

}

void modules::register_ntoskrnl_info_ops(win_kernel_state& state, proc_module& mod)
{
	auto* st = &state;
	auto* m = &mod;

	state.redirect(mod, "KeQueryPerformanceCounter",
		[](vcpu&, emu_object<std::int64_t> frequency) -> std::int64_t
		{
			const auto now = std::chrono::steady_clock::now().time_since_epoch();
			const auto ticks = std::chrono::duration_cast<win_ticks>(now).count();

			if (frequency)
				frequency.write(perf_frequency);

			THREAD_LOG_INFO("KeQueryPerformanceCounter(frequency=0x{:X}) -> {}",
				frequency.address(), ticks);

			return ticks;
		});

	
	state.redirect(mod, "KeQueryUnbiasedInterruptTime", [](vcpu&) -> std::uint64_t
	{
		const auto now = std::chrono::steady_clock::now().time_since_epoch();
		const auto ticks = static_cast<std::uint64_t>(
			std::chrono::duration_cast<win_ticks>(now).count());

		THREAD_LOG_INFO("KeQueryUnbiasedInterruptTime() -> {}", ticks);
		return ticks;
	});

	state.redirect(mod, "KeQueryInterruptTimePrecise",
		[](vcpu&, emu_object<std::uint64_t> out) -> std::uint64_t
		{
			const auto now = std::chrono::steady_clock::now().time_since_epoch();
			const auto ticks = static_cast<std::uint64_t>(
				std::chrono::duration_cast<win_ticks>(now).count());

			if (out)
				out.write(ticks);

			THREAD_LOG_INFO("KeQueryInterruptTimePrecise(0x{:X}) -> {}",
				out.address(), ticks);
			return ticks;
		});

	state.redirect(mod, "KeQueryTimeIncrement", [](vcpu&) -> std::uint32_t
	{
		THREAD_LOG_INFO("KeQueryTimeIncrement() -> {}", clock_increment_100ns);
		return clock_increment_100ns;
	});

	
	auto system_time = [](vcpu&, emu_object<std::int64_t> current_time)
	{
		if (!current_time)
			return;

		const auto now = static_cast<std::int64_t>(win_system_time());
		current_time.write(now);

		THREAD_LOG_INFO("KeQuerySystemTime() -> {}", now);
	};

	state.redirect(mod, "KeQuerySystemTimePrecise", system_time);

	
	state.redirect(mod, "KeQueryActiveProcessorCount",
		[st](vcpu& cpu, emu_object<std::uint64_t> active_processors) -> std::uint32_t
		{
			const auto count = cpu.emu()->cpus().size();

			if (active_processors)
				active_processors.write(affinity_mask(count));

			st->kuser_shared_data.field(&_KUSER_SHARED_DATA::ActiveProcessorCount)
				.write(static_cast<std::uint32_t>(count));

			THREAD_LOG_INFO("KeQueryActiveProcessorCount(active_processors=0x{:X}) -> {}",
				active_processors.address(), count);

			return static_cast<std::uint32_t>(count);
		});

	
	state.redirect(mod, "KeQueryActiveProcessorCountEx",
		[](vcpu& cpu, const std::uint16_t group_number) -> std::uint32_t
		{
			constexpr std::uint16_t all_processor_groups = 0xFFFF;

			const auto count = (group_number == 0 || group_number == all_processor_groups)
				? static_cast<std::uint32_t>(cpu.emu()->cpus().size())
				: 0;

			THREAD_LOG_INFO("KeQueryActiveProcessorCountEx(group={}) -> {}",
				group_number, count);

			return count;
		});

	
	state.redirect(mod, "KeGetCurrentProcessorNumberEx",
		[](vcpu& cpu, emu_object<_PROCESSOR_NUMBER> proc_number) -> std::uint32_t
		{
			const auto number = static_cast<std::uint32_t>(cpu.id());

			if (proc_number)
			{
				_PROCESSOR_NUMBER out{};
				out.Number = static_cast<std::uint8_t>(number);

				proc_number.write(out);
			}

			THREAD_LOG_INFO("KeGetCurrentProcessorNumberEx(0x{:X}) -> {}",
				proc_number.address(), number);

			return number;
		});

	
	state.redirect(mod, "KeAreAllApcsDisabled", [st](vcpu& cpu) -> bool
	{
		const auto t = std::dynamic_pointer_cast<win_thread>(cpu.thread());
		const auto special = (t && t->ethread())
			? static_cast<std::int32_t>(t->special_apc_disable().read())
			: 0;

		auto* emulator = st->emulator();
		const auto irql = emulator ? emulator->irql(cpu) : passive_level;
		const bool disabled = special != 0 || irql != passive_level;

		THREAD_LOG_INFO("KeAreAllApcsDisabled(): special_apc_disable={}, irql={} -> {}",
			special, irql, disabled);

		return disabled;
	});

	state.redirect(mod, "PsGetCurrentProcess", [st](vcpu& cpu) -> addr_t
	{
		const auto t = cpu.thread();
		auto proc = t ? std::dynamic_pointer_cast<windows_process>(t->proc()) : nullptr;

		if (!proc)
			proc = st->sys_proc;

		const auto eprocess = proc->eprocess().address();

		if (!eprocess)
			THREAD_LOG_WARN("PsGetCurrentProcess: pid={} has no EPROCESS", proc->id());

		THREAD_LOG_INFO("PsGetCurrentProcess() -> 0x{:X} (pid={})", eprocess, proc->id());

		return eprocess;
	});

	
	state.redirect(mod, "IoGetCurrentProcess", [st](vcpu& cpu) -> addr_t
	{
		const auto t = cpu.thread();
		auto proc = t ? std::dynamic_pointer_cast<windows_process>(t->proc()) : nullptr;

		if (!proc)
			proc = st->sys_proc;

		const auto eprocess = proc->eprocess().address();

		if (!eprocess)
			THREAD_LOG_WARN("IoGetCurrentProcess: pid={} has no EPROCESS", proc->id());

		THREAD_LOG_INFO("IoGetCurrentProcess() -> 0x{:X} (pid={})", eprocess, proc->id());

		return eprocess;
	});

	state.redirect(mod, "PsGetThreadProcess",
		[](vcpu&, emu_object<_ETHREAD> thread) -> addr_t
		{
			if (!thread)
				return 0;

			const auto process = thread.field(&_ETHREAD::Tcb).field(&_KTHREAD::Process).read();
			const auto eprocess = static_cast<addr_t>(
				reinterpret_cast<std::uintptr_t>(process));

			THREAD_LOG_INFO("PsGetThreadProcess(0x{:X}) -> 0x{:X}",
				thread.address(), eprocess);
			return eprocess;
		});

	state.redirect(mod, "PsGetProcessId",
		[](vcpu&, emu_object<_EPROCESS> process) -> addr_t
		{
			if (!process)
			{
				THREAD_LOG_WARN("PsGetProcessId: null process");
				return 0;
			}

			const auto id = guest_va(process.field(&_EPROCESS::UniqueProcessId).read());

			THREAD_LOG_INFO("PsGetProcessId(0x{:X}) -> {}", process.address(), id);

			return id;
		});

	
	auto current_process_id = [st](vcpu& cpu) -> addr_t
	{
		const auto t = std::dynamic_pointer_cast<win_thread>(cpu.thread());

		const auto id = (t && t->ethread())
			? guest_va(t->client_id().field(&_CLIENT_ID::UniqueProcess).read())
			: st->sys_proc->id();

		THREAD_LOG_INFO("PsGetCurrentProcessId() -> {}", id);

		return id;
	};

	state.redirect(mod, "PsGetCurrentThreadProcessId", current_process_id);
	state.redirect(mod, "PsGetCurrentProcessId", current_process_id);

	state.redirect(mod, "PsGetCurrentThreadId", [](vcpu& cpu) -> addr_t
	{
		const auto t = std::dynamic_pointer_cast<win_thread>(cpu.thread());

		const auto id = (t && t->ethread())
			? guest_va(t->client_id().field(&_CLIENT_ID::UniqueThread).read())
			: (cpu.thread() ? cpu.thread()->id() : 0);

		THREAD_LOG_INFO("PsGetCurrentThreadId() -> {}", id);

		return id;
	});

	state.redirect(mod, "RtlGetVersion",
		[st](vcpu& cpu, emu_object<_RTL_OSVERSIONINFOEXW> version_information) -> NTSTATUS
		{
			if (!version_information)
				return STATUS_INVALID_PARAMETER;

			const auto size = version_information
				.field(&_RTL_OSVERSIONINFOEXW::dwOSVersionInfoSize).read();

			if (size != sizeof(_RTL_OSVERSIONINFOW) && size != sizeof(_RTL_OSVERSIONINFOEXW))
			{
				THREAD_LOG_WARN("RtlGetVersion: dwOSVersionInfoSize={} is neither 0x{:X} nor 0x{:X}",
					size, sizeof(_RTL_OSVERSIONINFOW), sizeof(_RTL_OSVERSIONINFOEXW));
				return STATUS_INVALID_PARAMETER;
			}

			const auto shared = st->kuser_shared_data.read();

			_RTL_OSVERSIONINFOEXW out{};
			out.dwOSVersionInfoSize = size;
			out.dwMajorVersion = shared.NtMajorVersion;
			out.dwMinorVersion = shared.NtMinorVersion;
			out.dwBuildNumber = shared.NtBuildNumber;
			out.dwPlatformId = ver_platform_win32_nt;
			out.wProductType = ver_nt_workstation;

			
			cpu.curr_addr_space()->write_mem(version_information.address(), &out, size);

			THREAD_LOG_INFO("RtlGetVersion(0x{:X}) -> {}.{}.{}",
				version_information.address(), out.dwMajorVersion, out.dwMinorVersion,
				out.dwBuildNumber);

			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "VerSetConditionMask",
		[](vcpu&, const std::uint64_t condition_mask, const std::uint32_t type_mask,
			const std::uint8_t condition) -> std::uint64_t
		{
			auto out = condition_mask;

			for (unsigned bit = 0; bit < 32; ++bit)
			{
				if (!(type_mask & (1u << bit)))
					continue;

				const auto shift = static_cast<unsigned>(bit * 3);
				out &= ~(std::uint64_t{7} << shift);
				out |= static_cast<std::uint64_t>(condition & 7) << shift;
			}

			THREAD_LOG_INFO("VerSetConditionMask(0x{:X}, type=0x{:X}, cond={}) -> 0x{:X}",
				condition_mask, type_mask, condition, out);
			return out;
		});

	state.redirect(mod, "RtlVerifyVersionInfo",
		[st](vcpu& cpu, emu_object<_RTL_OSVERSIONINFOEXW> version_information,
			const std::uint32_t type_mask, const std::uint64_t condition_mask) -> NTSTATUS
		{
			if (!version_information)
				return STATUS_INVALID_PARAMETER;

			constexpr std::uint32_t ver_minorversion = 0x01;
			constexpr std::uint32_t ver_majorversion = 0x02;
			constexpr std::uint32_t ver_buildnumber = 0x04;
			constexpr std::uint32_t ver_platformid = 0x08;
			constexpr std::uint32_t ver_servicepackminor = 0x10;
			constexpr std::uint32_t ver_servicepackmajor = 0x20;
			constexpr std::uint32_t ver_suitename = 0x40;
			constexpr std::uint32_t ver_product_type = 0x80;

			constexpr std::uint8_t ver_equal = 1;
			constexpr std::uint8_t ver_greater = 2;
			constexpr std::uint8_t ver_greater_equal = 3;
			constexpr std::uint8_t ver_less = 4;
			constexpr std::uint8_t ver_less_equal = 5;
			constexpr std::uint8_t ver_and = 6;
			constexpr std::uint8_t ver_or = 7;

			auto& space = *cpu.curr_addr_space();
			const auto size = version_information
				.field(&_RTL_OSVERSIONINFOEXW::dwOSVersionInfoSize).read();

			_RTL_OSVERSIONINFOEXW info{};
			const auto available = std::min<std::size_t>(std::max<std::uint32_t>(size,
				sizeof(std::uint32_t)), sizeof(info));
			space.read_mem(version_information.address(), &info, available);

			const auto shared = st->kuser_shared_data.read();
			const auto satisfies = [](const std::uint8_t condition, const std::uint64_t wanted,
				const std::uint64_t actual) -> bool
			{
				switch (condition)
				{
				case ver_equal: return actual == wanted;
				case ver_greater: return actual > wanted;
				case ver_greater_equal: return actual >= wanted;
				case ver_less: return actual < wanted;
				case ver_less_equal: return actual <= wanted;
				default: return true;
				}
			};

			bool ok = true;

			const auto check = [&](const std::uint32_t type, const unsigned bit,
				const std::uint64_t wanted, const std::uint64_t actual)
			{
				if (!(type_mask & type))
					return;

				const auto condition = static_cast<std::uint8_t>(
					(condition_mask >> (bit * 3)) & 7);

				if (!satisfies(condition, wanted, actual))
					ok = false;
			};

			check(ver_majorversion, 1, info.dwMajorVersion, shared.NtMajorVersion);
			check(ver_minorversion, 0, info.dwMinorVersion, shared.NtMinorVersion);
			check(ver_buildnumber, 2, info.dwBuildNumber, shared.NtBuildNumber);
			check(ver_platformid, 3, info.dwPlatformId, ver_platform_win32_nt);
			check(ver_servicepackmajor, 5, info.wServicePackMajor, 0);
			check(ver_servicepackminor, 4, info.wServicePackMinor, 0);
			check(ver_product_type, 7, info.wProductType, ver_nt_workstation);

			if (type_mask & ver_suitename)
			{
				const auto condition = static_cast<std::uint8_t>(
					(condition_mask >> (6 * 3)) & 7);
				const auto wanted = static_cast<std::uint32_t>(info.wSuiteMask);
				const auto actual = win_suite_mask;

				if (wanted)
				{
					if (condition == ver_and)
						ok = (actual & wanted) == wanted;
					else if (condition == ver_or)
						ok = (actual & wanted) != 0;
					else if (!satisfies(condition, wanted, actual))
						ok = false;
				}
			}

			THREAD_LOG_INFO("RtlVerifyVersionInfo(major={}, minor={}, build={}, type=0x{:X}, "
				"cond=0x{:X}) -> {}",
				info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber, type_mask,
				condition_mask, ok ? "match" : "mismatch");

			return ok ? STATUS_SUCCESS : 0xC0000059; 
		});

	
	state.redirect(mod, "MmGetSystemRoutineAddress",
		[m](vcpu& cpu, emu_object<_UNICODE_STRING> system_routine_name) -> addr_t
		{
			const auto name = narrow_wstring(win::read_unicode_string(system_routine_name));

			if (name.empty())
				return 0;

			const auto addr = m->find_export(name);

			if (!addr)
				THREAD_LOG_WARN("MmGetSystemRoutineAddress: '{}' is not exported by {}",
					name, m->name);

			THREAD_LOG_INFO("MmGetSystemRoutineAddress('{}') -> 0x{:X}", name, addr.value_or(0));

			return addr.value_or(0);
		});

	
	
	
	state.redirect(mod, "RtlRandomEx",
		[](vcpu&, emu_object<std::uint32_t> seed) -> std::uint32_t
		{
			if (!seed)
				return 0;

			constexpr std::uint32_t multiplier = 0x7FFFFFED;
			constexpr std::uint32_t increment = 0x7FFFFFC3;
			constexpr std::uint32_t modulus = 0x7FFFFFFF;

			const auto value = static_cast<std::uint32_t>(
				(static_cast<std::uint64_t>(seed.read()) * multiplier + increment) % modulus);

			seed.write(value);

			THREAD_LOG_INFO("RtlRandomEx(seed=0x{:X}) -> {}", seed.address(), value);

			return value;
		});

	state.redirect(mod, "RtlTimeToTimeFields",
		[](vcpu&, emu_object<std::int64_t> time, emu_object<_TIME_FIELDS> time_fields)
		{
			if (!time || !time_fields)
				return;

			namespace chrono = std::chrono;

			const auto since_1970 = win_ticks(time.read() - win_epoch_delta_100ns);
			const auto point = chrono::sys_time<win_ticks>(since_1970);
			const auto day = chrono::floor<chrono::days>(point);

			const chrono::year_month_day date(day);
			const chrono::hh_mm_ss clock(chrono::floor<chrono::milliseconds>(point - day));

			_TIME_FIELDS out{};
			out.Year = static_cast<short>(static_cast<int>(date.year()));
			out.Month = static_cast<short>(static_cast<unsigned>(date.month()));
			out.Day = static_cast<short>(static_cast<unsigned>(date.day()));
			out.Hour = static_cast<short>(clock.hours().count());
			out.Minute = static_cast<short>(clock.minutes().count());
			out.Second = static_cast<short>(clock.seconds().count());
			out.Milliseconds = static_cast<short>(clock.subseconds().count());
			out.Weekday = static_cast<short>(chrono::weekday(day).c_encoding());

			time_fields.write(out);

			THREAD_LOG_INFO("RtlTimeToTimeFields({}) -> {}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
				time.read(), out.Year, out.Month, out.Day, out.Hour, out.Minute,
				out.Second, out.Milliseconds);
		});

	state.redirect(mod, "RtlTimeFieldsToTime",
		[](vcpu&, emu_object<_TIME_FIELDS> time_fields, emu_object<std::int64_t> time)
			-> std::uint8_t
		{
			if (!time_fields || !time)
				return 0;

			namespace chrono = std::chrono;

			const auto f = time_fields.read();
			const chrono::year_month_day date{
				chrono::year{ f.Year },
				chrono::month{ static_cast<unsigned>(f.Month) },
				chrono::day{ static_cast<unsigned>(f.Day) } };

			if (!date.ok() || f.Hour < 0 || f.Hour > 23 || f.Minute < 0 || f.Minute > 59
				|| f.Second < 0 || f.Second > 59 || f.Milliseconds < 0 || f.Milliseconds > 999)
			{
				THREAD_LOG_WARN("RtlTimeFieldsToTime: {}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} "
					"is not a valid time", f.Year, f.Month, f.Day, f.Hour, f.Minute,
					f.Second, f.Milliseconds);
				return 0;
			}

			const auto point = chrono::sys_days{ date }
				+ chrono::hours{ f.Hour } + chrono::minutes{ f.Minute }
				+ chrono::seconds{ f.Second } + chrono::milliseconds{ f.Milliseconds };

			const auto since_1970 = chrono::duration_cast<win_ticks>(
				point.time_since_epoch()).count();
			const auto value = since_1970 + win_epoch_delta_100ns;

			time.write(value);

			THREAD_LOG_INFO("RtlTimeFieldsToTime({}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}) -> {}",
				f.Year, f.Month, f.Day, f.Hour, f.Minute, f.Second, f.Milliseconds, value);

			return 1;
		});
}
