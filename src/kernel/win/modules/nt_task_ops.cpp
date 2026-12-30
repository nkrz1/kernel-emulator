#include "nt_task_ops.hpp"
#include "../win_kernel.hpp"
#include "../dispatcher.hpp"
#include "../eprocess.hpp"
#include "../objects.hpp"
#include "../status.hpp"
#include "../string.hpp"
#include "../thread.hpp"
#include "../types.hpp"
#include "../../../emu/calling_conv.hpp"
#include "../../../util/log.hpp"
#include "../../../util/string.hpp"
#include <chrono>
#include <string_view>
#include <vector>

namespace
{

enum thread_information_class : std::uint32_t
{
	thread_basic_information       = 0,
	thread_times                   = 1,
	thread_am_i_last_thread        = 12,
	thread_quantum_reset           = 14,
	thread_hide_from_debugger      = 17,
	thread_is_terminated           = 20,
};

enum process_information_class : std::uint32_t
{
	process_basic_information   = 0,
	process_debug_port          = 7,
	process_wow64_information   = 26,
	process_image_file_name     = 27,
	process_debug_object_handle = 30,
	process_debug_flags         = 31,
	process_cookie              = 36,
	process_tls_information     = 35,
	process_command_line        = 60,
};


#pragma pack(push, 8)
struct process_tls_information_t
{
	std::uint32_t flags;
	std::uint32_t operation;
	std::uint32_t thread_data_count;
	std::uint32_t tls_index;
	std::uint64_t reserved;
};

struct thread_tls_information_t
{
	std::uint64_t new_tls_data;
	std::uint64_t old_tls_data;
};
#pragma pack(pop)

constexpr std::uint32_t process_tls_replace_index = 0;
constexpr std::uint32_t process_tls_replace_vector = 1;

#pragma pack(push, 8)
struct thread_basic_information_t
{
	NTSTATUS      exit_status;
	std::uint32_t padding;
	addr_t        teb_base_address;
	addr_t        unique_process;
	addr_t        unique_thread;
	std::uint64_t affinity_mask;
	std::int32_t  priority;
	std::int32_t  base_priority;
};

struct process_basic_information_t
{
	NTSTATUS      exit_status;
	std::uint32_t padding;
	addr_t        peb_base_address;
	std::uint64_t affinity_mask;
	std::int32_t  base_priority;
	std::uint32_t padding2;
	addr_t        unique_process_id;
	addr_t        inherited_from_unique_process_id;
};

struct kernel_user_times_t
{
	std::int64_t create_time;
	std::int64_t exit_time;
	std::int64_t kernel_time;
	std::int64_t user_time;
};

struct processor_number_t
{
	std::uint16_t group;
	std::uint8_t  number;
	std::uint8_t  reserved;
};
#pragma pack(pop)

static_assert(sizeof(thread_basic_information_t) == 0x30);
static_assert(sizeof(process_basic_information_t) == 0x30);


constexpr std::uint64_t current_thread_handle = ~std::uint64_t{1};
constexpr std::uint64_t current_process_handle = ~std::uint64_t{0};

std::shared_ptr<win_thread> thread_from_handle(win_kernel_state& state, vcpu& cpu,
	const std::uint64_t handle)
{
	if (handle == current_thread_handle)
		return std::dynamic_pointer_cast<win_thread>(cpu.thread());

	const auto entry = state.sys_proc->handle_table().lookup_handle(handle);

	if (!entry)
		return {};

	
	
	if (const auto obj = state.objs.get_object<thread_object>(entry->body_addr))
		return std::dynamic_pointer_cast<win_thread>(obj->thread);

	return state.find_ethread(emu_object<_ETHREAD>(*cpu.curr_addr_space(), entry->body_addr));
}


constexpr std::uint32_t thread_create_suspended = 0x1;



constexpr std::uint64_t ps_attribute_client_id   = 0x10003;
constexpr std::uint64_t ps_attribute_teb_address = 0x10004;

#pragma pack(push, 1)
struct ps_attribute_t
{
	std::uint64_t attribute;
	std::uint64_t size;
	std::uint64_t value;         
	std::uint64_t return_length; 
};
#pragma pack(pop)

static_assert(sizeof(ps_attribute_t) == 0x20);



void write_thread_attributes(vcpu& cpu, const addr_t list, const win_thread& t)
{
	if (!list)
		return;

	auto& space = *cpu.curr_addr_space();
	const auto total = space.read_mem<std::uint64_t>(list);

	if (total < sizeof(std::uint64_t) + sizeof(ps_attribute_t))
		return;

	const auto count = (total - sizeof(std::uint64_t)) / sizeof(ps_attribute_t);

	for (std::uint64_t i = 0; i < count; ++i)
	{
		const auto at = list + sizeof(std::uint64_t) + i * sizeof(ps_attribute_t);
		const auto attr = space.read_mem<ps_attribute_t>(at);

		if (!attr.value)
			continue;

		std::uint64_t written = 0;

		if (attr.attribute == ps_attribute_client_id && attr.size >= sizeof(_CLIENT_ID))
		{
			
			space.write_mem(static_cast<addr_t>(attr.value), t.client_id().read());
			written = sizeof(_CLIENT_ID);
		}
		else if (attr.attribute == ps_attribute_teb_address
			&& attr.size >= sizeof(addr_t) && t.teb())
		{
			space.write_mem<addr_t>(static_cast<addr_t>(attr.value), t.teb().address());
			written = sizeof(addr_t);
		}

		if (written && attr.return_length)
			space.write_mem<std::uint64_t>(static_cast<addr_t>(attr.return_length), written);
	}
}

}

void modules::register_ntoskrnl_task_ops(win_kernel_state& state, proc_module& mod)
{
	auto* st = &state;

	auto create_thread = [st](vcpu& cpu, emu_object<std::uint64_t> thread_handle,
		const std::uint32_t desired_access,
		[[maybe_unused]] emu_object<_OBJECT_ATTRIBUTES> object_attributes,
		const std::uint64_t process_handle, const addr_t start_routine, const addr_t argument,
		const std::uint32_t create_flags, [[maybe_unused]] const std::uint64_t zero_bits,
		const std::uint64_t stack_size, const std::uint64_t maximum_stack_size,
		const addr_t attribute_list) -> NTSTATUS
	{
		if (!thread_handle || !start_routine)
			return STATUS_INVALID_PARAMETER;

		if (process_handle != 0 && process_handle != current_process_handle)
		{
			THREAD_LOG_WARN("NtCreateThreadEx: process handle 0x{:X} is not this process",
				process_handle);
			return STATUS_INVALID_HANDLE;
		}

		
		
		
		const auto caller = cpu.thread()
			? std::dynamic_pointer_cast<win_user_proc>(cpu.thread()->proc())
			: nullptr;

		std::shared_ptr<thread> t;

		if (caller)
		{
			auto* const emulator = st->emulator();

			if (!emulator)
				return STATUS_NOT_IMPLEMENTED;

			
			
			const auto stack = maximum_stack_size ? maximum_stack_size : stack_size;

			t = emulator->create_user_thread(cpu, *caller, start_routine, argument,
				static_cast<std::size_t>(stack), (create_flags & thread_create_suspended) != 0);
		}
		else
		{
			const std::uint64_t args[] = { argument };
			t = st->sys_proc->create_thread(cpu, start_routine, args);
		}

		if (!t)
		{
			THREAD_LOG_ERR("NtCreateThreadEx: no thread could be started at 0x{:X}",
				start_routine);
			return STATUS_INSUFFICIENT_RESOURCES;
		}

		const auto wt = std::static_pointer_cast<win_thread>(t);
		const auto ethread = wt->ethread().address();

		if (!ethread)
		{
			THREAD_LOG_ERR("NtCreateThreadEx: tid={} has no ETHREAD", t->id());
			return STATUS_NO_MEMORY;
		}

		const auto handle = st->sys_proc->handle_table().create_handle(ethread, desired_access);
		thread_handle.write(handle);

		
		
		write_thread_attributes(cpu, attribute_list, *wt);

		THREAD_LOG_INFO("NtCreateThreadEx(start=0x{:X}, argument=0x{:X}, flags=0x{:X}, "
			"attributes=0x{:X}) -> tid={}, handle=0x{:X}{}",
			start_routine, argument, create_flags, attribute_list, t->id(), handle,
			(create_flags & thread_create_suspended) ? ", suspended" : "");

		return STATUS_SUCCESS;
	};

	auto open_thread = [st](vcpu&, emu_object<std::uint64_t> thread_handle,
		const std::uint32_t desired_access,
		[[maybe_unused]] emu_object<_OBJECT_ATTRIBUTES> object_attributes,
		emu_object<_CLIENT_ID> client_id) -> NTSTATUS
	{
		if (!thread_handle)
			return STATUS_INVALID_PARAMETER;

		thread_handle.write(0);

		if (!client_id)
		{
			THREAD_LOG_WARN("NtOpenThread: nothing here names a thread, so a client id is the "
				"only way to open one");
			return STATUS_INVALID_PARAMETER;
		}

		const auto tid = guest_va(client_id.field(&_CLIENT_ID::UniqueThread).read());
		const auto t = std::dynamic_pointer_cast<win_thread>(
			st->find_thread(static_cast<process::thread_id_type>(tid)));

		const auto ethread = t ? t->ethread().address() : 0;

		if (!ethread)
		{
			THREAD_LOG_WARN("NtOpenThread: no thread {}", tid);
			return STATUS_INVALID_CID;
		}

		st->objs.reference_object(ethread);
		const auto handle = st->sys_proc->handle_table().create_handle(ethread, desired_access);

		thread_handle.write(handle);

		THREAD_LOG_INFO("NtOpenThread(tid={}) -> handle=0x{:X}", tid, handle);

		return STATUS_SUCCESS;
	};

	auto terminate_thread = [st](vcpu& cpu, const std::uint64_t thread_handle,
		const NTSTATUS exit_status) -> NTSTATUS
	{
		const auto self = cpu.thread();

		
		
		const auto t = thread_handle
			? thread_from_handle(*st, cpu, thread_handle)
			: std::dynamic_pointer_cast<win_thread>(self);

		if (!t)
		{
			THREAD_LOG_WARN("NtTerminateThread: handle 0x{:X} is not a thread", thread_handle);
			return STATUS_INVALID_HANDLE;
		}

		THREAD_LOG_INFO("NtTerminateThread(tid={}, status=0x{:X})", t->id(), exit_status);

		t->set_exit_status(exit_status);

		if (t == self)
		{
			t->finish();
			cpu.stop();
			return STATUS_SUCCESS;
		}

		
		t->proc()->terminate_thread(t->id());

		return STATUS_SUCCESS;
	};

	auto delay_execution = [](vcpu& cpu, const bool alertable,
		emu_object<std::int64_t> delay_interval) -> NTSTATUS
	{
		if (!delay_interval)
			return STATUS_INVALID_PARAMETER;

		const auto ticks = delay_interval.read();
		const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
			win_ticks(ticks < 0 ? -ticks : ticks - win_system_time()));

		THREAD_LOG_INFO("NtDelayExecution(alertable={}, interval={}): {}ms",
			alertable, ticks, ms.count());

		if (ms > std::chrono::milliseconds::zero())
			thread_scheduler::sleep_current(cpu, ms);
		else
			thread_scheduler::yield_current(cpu);

		return STATUS_SUCCESS;
	};

	auto query_thread = [st](vcpu& cpu, const std::uint64_t thread_handle,
		const std::uint32_t thread_information_class, const addr_t thread_information,
		const std::uint32_t length, emu_object<std::uint32_t> return_length) -> NTSTATUS
	{
		const auto t = thread_from_handle(*st, cpu, thread_handle);

		if (!t)
			return STATUS_INVALID_HANDLE;

		auto& space = *cpu.curr_addr_space();

		switch (thread_information_class)
		{
		case thread_basic_information:
		{
			if (return_length)
				return_length.write(sizeof(thread_basic_information_t));

			if (length < sizeof(thread_basic_information_t))
				return STATUS_INFO_LENGTH_MISMATCH;

			thread_basic_information_t info{};
			info.exit_status = t->exit_status();
			info.teb_base_address = t->teb().address();
			info.unique_process = t->proc()->id();
			info.unique_thread = t->id();
			info.affinity_mask = 1;

			emu_object<thread_basic_information_t>(space, thread_information).write(info);

			THREAD_LOG_INFO("NtQueryInformationThread(tid={}, ThreadBasicInformation)", t->id());

			return STATUS_SUCCESS;
		}

		case thread_times:
		{
			if (return_length)
				return_length.write(sizeof(kernel_user_times_t));

			if (length < sizeof(kernel_user_times_t))
				return STATUS_INFO_LENGTH_MISMATCH;

			
			kernel_user_times_t times{};
			times.create_time = static_cast<std::int64_t>(win_system_time());

			emu_object<kernel_user_times_t>(space, thread_information).write(times);

			THREAD_LOG_WARN("NtQueryInformationThread(tid={}, ThreadTimes): no cpu time is "
				"accounted here, so the kernel and user times are zero", t->id());

			return STATUS_SUCCESS;
		}

		case thread_is_terminated:
		{
			if (return_length)
				return_length.write(sizeof(std::uint32_t));

			if (length < sizeof(std::uint32_t))
				return STATUS_INFO_LENGTH_MISMATCH;

			emu_object<std::uint32_t>(space, thread_information).write(0);

			THREAD_LOG_INFO("NtQueryInformationThread(tid={}, ThreadIsTerminated) -> false",
				t->id());

			return STATUS_SUCCESS;
		}

		case thread_am_i_last_thread:
		{
			if (return_length)
				return_length.write(sizeof(std::uint32_t));

			if (length < sizeof(std::uint32_t))
				return STATUS_INFO_LENGTH_MISMATCH;

			std::size_t live = 0;

			if (const auto proc = std::dynamic_pointer_cast<windows_process>(t->proc()))
				proc->for_each_thread([&](win_thread& other)
				{
					if (!other.is_finished())
						++live;
				});

			const std::uint32_t last = live <= 1 ? 1 : 0;
			emu_object<std::uint32_t>(space, thread_information).write(last);

			THREAD_LOG_INFO("NtQueryInformationThread(tid={}, ThreadAmILastThread) -> {} "
				"({} running)", t->id(), last != 0, live);

			return STATUS_SUCCESS;
		}

		default:
			THREAD_LOG_WARN("NtQueryInformationThread: unhandled class {}",
				thread_information_class);
			return STATUS_INVALID_INFO_CLASS;
		}
	};

	auto resolve_process = [st](vcpu& cpu,
		const std::uint64_t process_handle) -> std::shared_ptr<windows_process>
	{
		if (process_handle == 0 || process_handle == current_process_handle)
		{
			const auto t = cpu.thread();
			const auto proc = t
				? std::dynamic_pointer_cast<windows_process>(t->proc())
				: nullptr;

			return proc ? proc : st->sys_proc;
		}

		const auto entry = st->sys_proc->handle_table().lookup_handle(process_handle);

		if (!entry)
			return {};

		for (const auto& [id, p] : st->process_list())
		{
			const auto proc = std::dynamic_pointer_cast<windows_process>(p);

			if (proc && proc->eprocess()
				&& proc->eprocess().address() == entry->body_addr)
				return proc;
		}

		return {};
	};

	auto get_next_process = [st, resolve_process](vcpu& cpu, const std::uint64_t process_handle,
		const std::uint32_t desired_access,
		[[maybe_unused]] const std::uint32_t handle_attributes,
		[[maybe_unused]] const std::uint32_t flags,
		emu_object<std::uint64_t> new_handle) -> NTSTATUS
	{
		std::uint64_t current_id = 0;

		if (process_handle != 0)
		{
			const auto current = resolve_process(cpu, process_handle);

			if (!current)
			{
				THREAD_LOG_WARN("NtGetNextProcess(handle=0x{:X}): not a process handle",
					process_handle);
				return STATUS_INVALID_HANDLE;
			}

			current_id = current->id();
		}

		const auto list = st->process_list();

		for (const auto& [id, p] : list)
		{
			if (process_handle != 0 && id <= current_id)
				continue;

			const auto proc = std::dynamic_pointer_cast<windows_process>(p);

			if (!proc || !proc->eprocess())
				continue;

			const auto eprocess = proc->eprocess().address();

			if (!st->objs.has_object(eprocess))
				st->objs.register_object(eprocess, {});

			const auto handle = st->sys_proc->handle_table().create_handle(
				eprocess, desired_access);

			if (new_handle)
				new_handle.write(handle);

			THREAD_LOG_INFO("NtGetNextProcess(handle=0x{:X}) -> pid={}, handle=0x{:X}",
				process_handle, id, handle);

			return STATUS_SUCCESS;
		}

		if (new_handle)
			new_handle.write(0);

		THREAD_LOG_INFO("NtGetNextProcess(handle=0x{:X}): no more processes",
			process_handle);

		return STATUS_NO_MORE_ENTRIES;
	};

	auto query_process = [st, resolve_process](vcpu& cpu, const std::uint64_t process_handle,
		const std::uint32_t process_information_class, const addr_t process_information,
		const std::uint32_t length, emu_object<std::uint32_t> return_length) -> NTSTATUS
	{
		if (process_handle != 0 && process_handle != current_process_handle)
		{
			const auto entry = st->sys_proc->handle_table().lookup_handle(process_handle);

			if (!entry)
				return STATUS_INVALID_HANDLE;
		}

		auto& space = *cpu.curr_addr_space();

		switch (process_information_class)
		{
		case process_basic_information:
		{
			if (return_length)
				return_length.write(sizeof(process_basic_information_t));

			if (length < sizeof(process_basic_information_t))
				return STATUS_INFO_LENGTH_MISMATCH;

			process_basic_information_t info{};
			info.unique_process_id = st->sys_proc->id();
			info.affinity_mask = 1;
			info.base_priority = 8;

			emu_object<process_basic_information_t>(space, process_information).write(info);

			THREAD_LOG_INFO("NtQueryInformationProcess(ProcessBasicInformation) -> pid={}",
				st->sys_proc->id());

			return STATUS_SUCCESS;
		}

		case process_debug_port:
		case process_debug_object_handle:
		{
			if (return_length)
				return_length.write(sizeof(addr_t));

			if (length < sizeof(addr_t))
				return STATUS_INFO_LENGTH_MISMATCH;

			emu_object<addr_t>(space, process_information).write(0);

			THREAD_LOG_INFO("NtQueryInformationProcess(class={}) -> no debugger",
				process_information_class);

			return process_information_class == process_debug_object_handle
				? STATUS_PORT_NOT_SET : STATUS_SUCCESS;
		}

		
		case process_wow64_information:
		{
			if (return_length)
				return_length.write(sizeof(addr_t));

			if (length < sizeof(addr_t))
				return STATUS_INFO_LENGTH_MISMATCH;

			emu_object<addr_t>(space, process_information).write(0);

			THREAD_LOG_INFO("NtQueryInformationProcess(ProcessWow64Information) -> not wow64");

			return STATUS_SUCCESS;
		}

		
		case process_cookie:
		{
			if (return_length)
				return_length.write(sizeof(std::uint32_t));

			if (length < sizeof(std::uint32_t))
				return STATUS_INFO_LENGTH_MISMATCH;

			constexpr std::uint32_t cookie = 0x1EE7C0DE;
			emu_object<std::uint32_t>(space, process_information).write(cookie);

			THREAD_LOG_INFO("NtQueryInformationProcess(ProcessCookie) -> 0x{:X}", cookie);

			return STATUS_SUCCESS;
		}

		case process_command_line:
		{
			if (return_length)
				return_length.write(sizeof(_UNICODE_STRING));

			if (length < sizeof(_UNICODE_STRING))
				return STATUS_INFO_LENGTH_MISMATCH;

			_UNICODE_STRING us{};
			emu_object<_UNICODE_STRING>(space, process_information).write(us);

			THREAD_LOG_INFO("NtQueryInformationProcess(ProcessCommandLineInformation) -> "
				"empty");

			return STATUS_SUCCESS;
		}

		case process_image_file_name:
		{
			const auto proc = resolve_process(cpu, process_handle);

			if (!proc)
				return STATUS_INVALID_HANDLE;

			std::string image = "System";

			if (proc->eprocess())
			{
				const auto ep = proc->eprocess().read();
				const auto* const chars = reinterpret_cast<const char*>(ep.ImageFileName);
				auto len = std::size_t{0};

				while (len < sizeof(ep.ImageFileName) && chars[len])
					++len;

				if (len)
					image.assign(chars, len);
			}

			const auto wide = widen_string("\\Device\\HarddiskVolume1\\Windows\\System32\\" + image);
			const auto bytes = wide.size() * sizeof(char16_t);
			const auto needed = sizeof(_UNICODE_STRING) + bytes + sizeof(char16_t);

			if (return_length)
				return_length.write(static_cast<std::uint32_t>(needed));

			if (length < needed)
				return STATUS_INFO_LENGTH_MISMATCH;

			const auto text = process_information + sizeof(_UNICODE_STRING);

			_UNICODE_STRING us{};
			us.Length = static_cast<std::uint16_t>(bytes);
			us.MaximumLength = static_cast<std::uint16_t>(bytes + sizeof(char16_t));
			us.Buffer = guest_ptr<char16_t>(text);
			emu_object<_UNICODE_STRING>(space, process_information).write(us);

			std::u16string with_null = wide;
			with_null.push_back(u'\0');
			space.write_mem(text, with_null.data(),
				with_null.size() * sizeof(char16_t));

			THREAD_LOG_INFO("NtQueryInformationProcess(ProcessImageFileName) -> {}", image);

			return STATUS_SUCCESS;
		}

		default:
			THREAD_LOG_WARN("NtQueryInformationProcess: unhandled class {}",
				process_information_class);
			return STATUS_INVALID_INFO_CLASS;
		}
	};

	
	auto set_thread = [st](vcpu& cpu, const std::uint64_t thread_handle,
		const std::uint32_t thread_information_class, const addr_t thread_information,
		const std::uint32_t length) -> NTSTATUS
	{
		const auto t = thread_from_handle(*st, cpu, thread_handle);

		if (!t)
			return STATUS_INVALID_HANDLE;

		switch (thread_information_class)
		{
		case thread_hide_from_debugger:
		case thread_quantum_reset:
			THREAD_LOG_INFO("NtSetInformationThread(tid={}, class={}): accepted, and nothing "
				"here acts on it", t->id(), thread_information_class);
			return STATUS_SUCCESS;

		default:
			THREAD_LOG_WARN("NtSetInformationThread(tid={}, class={}, buffer=0x{:X}/{}): "
				"unhandled class", t->id(), thread_information_class, thread_information, length);
			return STATUS_INVALID_INFO_CLASS;
		}
	};

	auto set_process = [](vcpu& cpu, const std::uint64_t process_handle,
		const std::uint32_t process_information_class, const addr_t process_information,
		const std::uint32_t length) -> NTSTATUS
	{
		switch (process_information_class)
		{
		case process_tls_information:
		{
			if (length < sizeof(process_tls_information_t))
				return STATUS_INFO_LENGTH_MISMATCH;

			auto& space = *cpu.curr_addr_space();
			const auto header =
				emu_object<process_tls_information_t>(space, process_information).read();

			if (header.operation != process_tls_replace_vector)
			{
				THREAD_LOG_WARN("NtSetInformationProcess(ProcessTlsInformation): "
					"operation {} is not the vector swap", header.operation);
				return STATUS_INVALID_PARAMETER;
			}

			const auto entries = process_information + sizeof(process_tls_information_t);
			const auto room = (length - sizeof(process_tls_information_t))
				/ sizeof(thread_tls_information_t);

			if (header.thread_data_count > room)
				return STATUS_INFO_LENGTH_MISMATCH;

			const auto t = cpu.thread();
			const auto proc = t ? std::dynamic_pointer_cast<windows_process>(t->proc()) : nullptr;

			if (!proc)
				return STATUS_INVALID_HANDLE;

			std::uint32_t index = 0;

			proc->for_each_thread([&](win_thread& other)
			{
				if (index >= header.thread_data_count)
					return;

				const auto& teb = other.teb();

				if (!teb)
					return;

				emu_object<thread_tls_information_t> entry(space,
					entries + index * sizeof(thread_tls_information_t));

				auto data = entry.read();
				auto slot = teb.field(&_TEB64::ThreadLocalStoragePointer);

				data.old_tls_data = slot.read();
				slot.write(data.new_tls_data);

				entry.write(data);
				++index;
			});

			THREAD_LOG_INFO("NtSetInformationProcess(ProcessTlsInformation): swapped the tls "
				"vector of {} of {} thread(s)", index, header.thread_data_count);

			return STATUS_SUCCESS;
		}

		case process_debug_flags:
			THREAD_LOG_INFO("NtSetInformationProcess(class={}): accepted, and nothing here "
				"acts on it", process_information_class);
			return STATUS_SUCCESS;

		default:
			THREAD_LOG_WARN("NtSetInformationProcess(handle=0x{:X}, class={}, buffer=0x{:X}/{}): "
				"unhandled class",
				process_handle, process_information_class, process_information, length);
			return STATUS_INVALID_INFO_CLASS;
		}
	};

	
	auto suspend_thread = [st](vcpu& cpu, const std::uint64_t thread_handle,
		emu_object<std::uint32_t> previous_count) -> NTSTATUS
	{
		const auto t = thread_from_handle(*st, cpu, thread_handle);

		if (!t)
		{
			THREAD_LOG_WARN("NtSuspendThread: handle 0x{:X} is not a thread", thread_handle);
			return STATUS_INVALID_HANDLE;
		}

		const auto previous = t->suspend();

		if (previous_count)
			previous_count.write(previous);

		THREAD_LOG_INFO("NtSuspendThread(tid={}) -> was suspended {} time(s)",
			t->id(), previous);

		if (t == cpu.thread())
			thread_scheduler::yield_current(cpu);

		return STATUS_SUCCESS;
	};

	auto resume_thread = [st](vcpu& cpu, const std::uint64_t thread_handle,
		emu_object<std::uint32_t> previous_count) -> NTSTATUS
	{
		const auto t = thread_from_handle(*st, cpu, thread_handle);

		if (!t)
		{
			THREAD_LOG_WARN("NtResumeThread: handle 0x{:X} is not a thread", thread_handle);
			return STATUS_INVALID_HANDLE;
		}

		const auto previous = t->resume();

		if (previous_count)
			previous_count.write(previous);

		if (!previous)
			THREAD_LOG_WARN("NtResumeThread: tid={} was not suspended", t->id());
		else
			THREAD_LOG_INFO("NtResumeThread(tid={}) -> was suspended {} time(s)",
				t->id(), previous);

		return STATUS_SUCCESS;
	};

	auto alert_thread = [st](vcpu& cpu, const std::uint64_t thread_id) -> NTSTATUS
	{
		const auto t = std::dynamic_pointer_cast<win_thread>(
			st->find_thread(static_cast<process::thread_id_type>(thread_id)));

		if (!t)
		{
			THREAD_LOG_WARN("NtAlertThreadByThreadId: no thread {}", thread_id);
			return STATUS_INVALID_CID;
		}

		t->alert();

		THREAD_LOG_INFO("NtAlertThreadByThreadId(tid={})", t->id());

		return STATUS_SUCCESS;
	};

	auto wait_for_alert = [](vcpu& cpu, const addr_t address,
		emu_object<std::int64_t> timeout) -> NTSTATUS
	{
		const auto t = std::dynamic_pointer_cast<win_thread>(cpu.thread());

		if (!t)
			return STATUS_INVALID_PARAMETER;

		if (t->take_alert())
		{
			THREAD_LOG_INFO("NtWaitForAlertByThreadId(0x{:X}): an alert was already in hand",
				address);
			return STATUS_SUCCESS;
		}

		const auto when = win::read_timeout(timeout);

		win_thread::wait_state wait{};
		wait.deadline = when.deadline;
		wait.timed = when.timed;

		THREAD_LOG_INFO("NtWaitForAlertByThreadId(0x{:X}): parked {}",
			address, wait.timed ? "with a timeout" : "with no timeout");

		t->begin_wait(std::move(wait));
		thread_scheduler::yield_current(cpu);

		return STATUS_SUCCESS;
	};

	auto open_thread_token = [](vcpu&, const std::uint64_t thread_handle,
		const std::uint32_t desired_access, const bool open_as_self,
		emu_object<std::uint64_t> token_handle) -> NTSTATUS
	{
		if (token_handle)
			token_handle.write(0);

		THREAD_LOG_WARN("NtOpenThreadToken(handle=0x{:X}, access=0x{:X}, as_self={}): nothing "
			"here carries a token", thread_handle, desired_access, open_as_self);

		return STATUS_NO_TOKEN;
	};

	auto open_thread_token_ex = [open_thread_token](vcpu& cpu, const std::uint64_t thread_handle,
		const std::uint32_t desired_access, const bool open_as_self,
		[[maybe_unused]] const std::uint32_t handle_attributes,
		emu_object<std::uint64_t> token_handle) -> NTSTATUS
	{
		return open_thread_token(cpu, thread_handle, desired_access, open_as_self,
			std::move(token_handle));
	};

	auto terminate_process = [st](vcpu& cpu, const std::uint64_t process_handle,
		const NTSTATUS exit_status) -> NTSTATUS
	{
		if (process_handle != 0 && process_handle != current_process_handle)
		{
			THREAD_LOG_WARN("NtTerminateProcess: handle 0x{:X} is not this process",
				process_handle);
			return STATUS_INVALID_HANDLE;
		}

		const auto self = cpu.thread();

		
		const auto proc = self
			? std::dynamic_pointer_cast<windows_process>(self->proc())
			: nullptr;
		auto& target = proc ? *proc : *st->sys_proc;

		
		std::vector<process::thread_id_type> ids;

		target.for_each_thread([&](win_thread& t)
		{
			if (!self || t.id() != self->id())
				ids.push_back(t.id());
		});

		THREAD_LOG_INFO("NtTerminateProcess(status=0x{:X}): ending {} other thread(s)",
			exit_status, ids.size());

		
		target.for_each_thread([exit_status](win_thread& t) { t.set_exit_status(exit_status); });

		for (const auto id : ids)
			target.terminate_thread(id);

		if (self)
			self->finish();

		cpu.stop();

		return STATUS_SUCCESS;
	};

	state.redirect_ntzw(mod, "GetCurrentProcessorNumber", [](vcpu& cpu) -> std::uint32_t
	{
		const auto id = static_cast<std::uint32_t>(cpu.id());
		THREAD_LOG_INFO("NtGetCurrentProcessorNumber() -> {}", id);
		return id;
	});

	auto current_processor_ex = [](vcpu& cpu,
		emu_object<processor_number_t> processor_number) -> std::uint32_t
	{
		const auto id = static_cast<std::uint32_t>(cpu.id());

		if (processor_number)
		{
			processor_number_t number{};
			number.number = static_cast<std::uint8_t>(id);
			processor_number.write(number);
		}

		THREAD_LOG_INFO("NtGetCurrentProcessorNumberEx() -> group 0, {}", id);

		return id;
	};

	state.redirect_ntzw(mod, "GetCurrentProcessorNumberEx", current_processor_ex);

	state.redirect_ntzw(mod, "YieldExecution", [](vcpu& cpu) -> NTSTATUS
	{
		THREAD_LOG_INFO("NtYieldExecution()");
		thread_scheduler::yield_current(cpu);
		return STATUS_SUCCESS;
	});

	state.redirect_ntzw(mod, "CreateThreadEx", create_thread);
	state.redirect_ntzw(mod, "OpenThread", open_thread);
	state.redirect_ntzw(mod, "TerminateThread", terminate_thread);
	state.redirect_ntzw(mod, "DelayExecution", delay_execution);
	state.redirect_ntzw(mod, "QueryInformationThread", query_thread);
	state.redirect_ntzw(mod, "QueryInformationProcess", query_process);
	state.redirect_ntzw(mod, "GetNextProcess", get_next_process);
	state.redirect_ntzw(mod, "SetInformationThread", set_thread);
	state.redirect_ntzw(mod, "SetInformationProcess", set_process);
	state.redirect_ntzw(mod, "SuspendThread", suspend_thread);
	state.redirect_ntzw(mod, "ResumeThread", resume_thread);
	
	state.redirect_ntzw(mod, "TestAlert", [](vcpu&) -> NTSTATUS
	{
		THREAD_LOG_INFO("NtTestAlert(): nothing queues an alert here");
		return STATUS_SUCCESS;
	});

	state.redirect_ntzw(mod, "AlertThreadByThreadId", alert_thread);
	state.redirect_ntzw(mod, "WaitForAlertByThreadId", wait_for_alert);
	state.redirect_ntzw(mod, "OpenThreadToken", open_thread_token);
	state.redirect_ntzw(mod, "OpenThreadTokenEx", open_thread_token_ex);
	state.redirect_ntzw(mod, "TerminateProcess", terminate_process);
}
