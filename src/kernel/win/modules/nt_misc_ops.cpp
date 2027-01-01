#include "nt_misc_ops.hpp"
#include "../dispatcher.hpp"
#include "../win_kernel.hpp"
#include "../driver.hpp"
#include "../pool.hpp"
#include "../status.hpp"
#include "../string.hpp"
#include "../thread.hpp"
#include "../types.hpp"
#include "../defs.hpp"
#include "../irp.hpp"
#include "../mdl.hpp"
#include "../../../emu/guest_call.hpp"
#include "../../../util/log.hpp"
#include "../../../util/string.hpp"
#include <algorithm>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstring>
#include <map>
#include <mutex>
#include <unordered_map>
#include <utility>
#include <vector>

namespace
{


constexpr std::size_t bugcheck_record_callback_routine = 0x10;
constexpr std::size_t bugcheck_record_component = 0x18;
constexpr std::size_t bugcheck_record_checksum = 0x20;
constexpr std::size_t bugcheck_record_reason = 0x28;
constexpr std::size_t bugcheck_record_state = 0x2C;

constexpr std::uint8_t bugcheck_record_registered = 1;


constexpr std::size_t callback_object_size = 0x38;
constexpr std::size_t callback_object_list_head = 0x10;
constexpr std::size_t callback_object_allow_multiple = 0x20;
constexpr std::uint32_t callback_object_signature = 0x6C6C6143;

struct callback_host final : win_object
{
	struct registration
	{
		addr_t function = 0;
		addr_t context = 0;
	};

	std::vector<registration> registrations;
	bool allow_multiple = false;
};

struct callback_registration_host final : win_object
{
	addr_t callback_object_addr = 0;
	addr_t function = 0;
	addr_t context = 0;
};



constexpr std::uint32_t dump_signature = 0x45474150;   
constexpr std::uint32_t dump_valid_dump = 0x34365544;  
constexpr std::uint32_t dump_end_signature = 0x444D5054;
constexpr std::uint32_t dump_buffer_size = 0x40000;
constexpr std::uint32_t dump_free_build = 0xF;



constexpr std::size_t triage_debugger_data_off  = 0x2070;
constexpr std::size_t triage_debugger_data_size = 0x2074;
constexpr std::size_t dump_debugger_data_off    = 0x3000;
constexpr std::size_t dump_context_off = 840;
constexpr std::size_t dump_context_pc_off = 3856;


enum token_information_class : std::uint32_t
{
	token_privileges      = 3,
	token_integrity_level = 25,
};


enum sid_attributes : std::uint32_t
{
	se_group_integrity = 0x00000020,
};

constexpr std::uint8_t security_mandatory_label_authority = 16;
constexpr std::uint32_t security_mandatory_high_rid = 12288;


enum image_verification_type : std::uint32_t
{
	image_verification_driver_info = 1,
	image_verification_block_info  = 4,
};

constexpr std::uint32_t image_verification_subtype(const image_verification_type type)
{
	return type == image_verification_driver_info ? 0u : 1u;
}



constexpr std::uint8_t security_descriptor_revision = 1;
constexpr std::uint8_t acl_revision = 2;
constexpr std::uint8_t acl_revision_ds = 4;
constexpr std::uint16_t se_owner_defaulted = 0x0001;
constexpr std::uint16_t se_group_defaulted = 0x0002;
constexpr std::uint16_t se_dacl_present = 0x0004;
constexpr std::uint16_t se_dacl_defaulted = 0x0008;
constexpr std::uint16_t se_sacl_present = 0x0010;
constexpr std::uint16_t se_sacl_defaulted = 0x0020;
constexpr std::uint16_t se_self_relative = 0x8000;


constexpr std::size_t ace_header_size = 4;
constexpr std::size_t ace_body_offset = 8;
constexpr std::size_t acl_header_size = 8;

bool valid_acl_revision(const std::uint32_t revision)
{
	return revision == acl_revision || revision == acl_revision_ds;
}

std::uint32_t sid_length(addr_space& space, const addr_t sid)
{
	if (!sid)
		return 0;

	const auto count = space.read_mem<std::uint8_t>(sid + 1);
	return 8u + 4u * static_cast<std::uint32_t>(count);
}


std::size_t acl_bytes_used(addr_space& space, const addr_t acl)
{
	const auto count = space.read_mem<std::uint16_t>(acl + 4);
	std::size_t used = acl_header_size;

	for (std::uint32_t i = 0; i < count; ++i)
	{
		const auto size = space.read_mem<std::uint16_t>(acl + used + 2);

		if (size < ace_body_offset)
			break;

		used += size;
	}

	return used;
}

NTSTATUS add_ace(vcpu& cpu, const addr_t acl, const std::uint32_t revision,
	const std::uint8_t type, const std::uint8_t flags, const std::uint32_t mask, const addr_t sid)
{
	if (!acl || !sid)
		return STATUS_INVALID_PARAMETER;

	if (!valid_acl_revision(revision))
		return STATUS_INVALID_ACL;

	auto& space = *cpu.curr_addr_space();
	const auto acl_size = space.read_mem<std::uint16_t>(acl + 2);
	const auto ace_size = ace_body_offset + sid_length(space, sid);
	const auto at = acl_bytes_used(space, acl);

	if (ace_size > 0xFFFF || at + ace_size > acl_size)
		return STATUS_BUFFER_TOO_SMALL;

	space.write_mem<std::uint8_t>(acl + at + 0, type);
	space.write_mem<std::uint8_t>(acl + at + 1, flags);
	space.write_mem<std::uint16_t>(acl + at + 2, static_cast<std::uint16_t>(ace_size));
	space.write_mem<std::uint32_t>(acl + at + ace_header_size, mask);

	for (std::size_t i = 0; i < ace_size - ace_body_offset; ++i)
		space.write_mem<std::uint8_t>(acl + at + ace_body_offset + i,
			space.read_mem<std::uint8_t>(sid + i));

	const auto count = space.read_mem<std::uint16_t>(acl + 4);
	space.write_mem<std::uint16_t>(acl + 4, static_cast<std::uint16_t>(count + 1));

	return STATUS_SUCCESS;
}

}


struct lookaside_default_stub
{
	std::mutex mtx;
	addr_t page = 0;
	addr_t allocate = 0;
	addr_t free_fn = 0;
};

void ensure_lookaside_default_stubs(vcpu& cpu, win_kernel_state& st,
	const std::shared_ptr<lookaside_default_stub>& s)
{
	std::scoped_lock lock(s->mtx);

	if (s->page)
		return;

	auto& space = st.kernel_space();
	const auto page = space.alloc(0x1000, prot_rw | prot_exec | prot_supervisor);

	if (!page)
		return;

	const std::vector<std::uint8_t> bytes(0x1000, 0xC3);
	space.write_mem(page, bytes.data(), bytes.size());
	s->page = page;
	s->allocate = page;
	s->free_fn = page + 1;

	auto* stp = &st;
	st.emu().hook_code(page, page + bytes.size() - 1,
		[s, stp](vcpu& hook_cpu, const addr_t addr, std::size_t)
		{
			const auto conv = hook_cpu.emu()->call_conv();

			if (!conv)
				return;

			if (addr == s->allocate)
			{
				const auto size = conv->arg<std::uint64_t>(hook_cpu, 1);
				const auto tag = conv->arg<std::uint32_t>(hook_cpu, 2);
				const auto lookaside = conv->arg<addr_t>(hook_cpu, 3);
				const auto allocated = stp->pool.allocate(
					size ? static_cast<std::size_t>(size) : 0x10,
					tag ? tag : pool_tag("Look"), true);

				THREAD_LOG_INFO("lookaside default allocate(size={}, tag='{}', list=0x{:X}) -> 0x{:X}",
					size, pool_tag_name(tag), lookaside, allocated);

				conv->ret(hook_cpu, allocated);
			}
			else
			{
				const auto entry = conv->arg<addr_t>(hook_cpu, 0);

				if (entry)
					stp->pool.free(entry);

				conv->ret(hook_cpu, std::uint64_t{ 0 });
			}

			hook_cpu.set_pc(hook_cpu.emu()->arch()->ret_addr(hook_cpu));
		});
}

void modules::register_ntoskrnl_misc_ops(win_kernel_state& state, proc_module& mod)
{
	auto* st = &state;
	const auto lookaside_stubs = std::make_shared<lookaside_default_stub>();

	
	state.redirect(mod, "KeBugCheck",
		[](vcpu& cpu, const std::uint32_t code)
		{
			THREAD_LOG_ERR("KeBugCheck(0x{:X}): the guest stopped the machine", code);

			if (const auto t = cpu.thread())
				t->finish();

			cpu.stop();
		});

	
	state.redirect(mod, "KeBugCheckEx",
		[](vcpu& cpu, const std::uint32_t code, const std::uint64_t p1, const std::uint64_t p2,
			const std::uint64_t p3, const std::uint64_t p4)
		{
			THREAD_LOG_ERR("KeBugCheckEx(0x{:X}, 0x{:X}, 0x{:X}, 0x{:X}, 0x{:X}): the guest "
				"stopped the machine", code, p1, p2, p3, p4);

			if (const auto t = cpu.thread())
				t->finish();

			cpu.stop();
		});

	
	state.redirect(mod, "ExGetPreviousMode", [](vcpu&) -> std::uint8_t
	{
		THREAD_LOG_INFO("ExGetPreviousMode() -> KernelMode");
		return 0;
	});

	state.redirect(mod, "KeInitializeMutant",
		[](vcpu&, emu_object<_KMUTANT> mutant, const std::uint8_t initial_owner)
		{
			if (!mutant)
				return;

			win::init_dispatcher(mutant, win::mutant_object, initial_owner ? 0 : 1);

			THREAD_LOG_INFO("KeInitializeMutant(mutant=0x{:X}, owned={})",
				mutant.address(), initial_owner != 0);
		});

	state.redirect(mod, "KeInitializeApc",
		[](vcpu&, emu_object<_KAPC> apc, const addr_t thread, const std::uint32_t environment,
			const addr_t kernel_routine, const addr_t rundown_routine,
			const addr_t normal_routine, const std::uint8_t mode, const addr_t context)
		{
			if (!apc)
				return;

			auto entry = apc.read();
			entry.Thread = guest_ptr<_KTHREAD>(thread);
			entry.KernelRoutine = guest_ptr<void>(kernel_routine);
			entry.RundownRoutine = guest_ptr<void>(rundown_routine);
			entry.NormalRoutine = guest_ptr<void>(normal_routine);
			entry.NormalContext = guest_ptr<void>(context);
			entry.ApcStateIndex = static_cast<char>(environment);
			entry.ApcMode = static_cast<char>(mode);
			apc.write(entry);

			THREAD_LOG_INFO("KeInitializeApc(apc=0x{:X}, thread=0x{:X}, env={}, kernel=0x{:X}, "
				"normal=0x{:X}, mode={})",
				apc.address(), thread, environment, kernel_routine, normal_routine, mode);
		});

	
	
	
	state.redirect(mod, "KeInsertQueueApc",
		[st](vcpu& cpu, emu_object<_KAPC> apc, const addr_t system_argument1,
			const addr_t system_argument2, const std::uint32_t increment) -> bool
		{
			if (!apc)
				return false;

			const auto entry = apc.read();
			const auto normal = guest_va(entry.NormalRoutine);
			const auto context = guest_va(entry.NormalContext);

			if (!normal)
			{
				THREAD_LOG_WARN("KeInsertQueueApc: 0x{:X} has no normal routine", apc.address());
				return true;
			}

			const std::uint64_t args[] = { context, system_argument1, system_argument2 };
			const auto t = st->sys_proc->create_thread(cpu, normal, args);

			THREAD_LOG_INFO("KeInsertQueueApc(apc=0x{:X}, 0x{:X}, 0x{:X}, increment={}): "
				"routine 0x{:X} runs as tid={}",
				apc.address(), system_argument1, system_argument2, increment, normal, t->id());

			return true;
		});

	state.redirect(mod, "KeInitializeQueue",
		[](vcpu&, const addr_t queue, const std::uint32_t maximum_threads) -> NTSTATUS
		{
			THREAD_LOG_INFO("KeInitializeQueue(queue=0x{:X}, max_threads={}): nothing here "
				"queues work items", queue, maximum_threads);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "KeRemoveQueue",
		[](vcpu& cpu, const addr_t queue, const addr_t wait_mode,
			emu_object<std::int64_t> timeout) -> addr_t
		{
			THREAD_LOG_INFO("KeRemoveQueue(queue=0x{:X}): nothing here queues work items, so "
				"this thread waits forever", queue);
			(void)wait_mode;
			(void)timeout;

			if (const auto t = std::dynamic_pointer_cast<win_thread>(cpu.thread()))
			{
				win_thread::wait_state w{};
				w.all = false;
				t->begin_wait(std::move(w));
				thread_scheduler::yield_current(cpu);
			}

			return 0;
		});

	state.redirect(mod, "ExTryQueueWorkItem",
		[](vcpu&, const addr_t work_item, const std::uint32_t priority) -> bool
		{
			THREAD_LOG_INFO("ExTryQueueWorkItem(item=0x{:X}, priority={}): accepted, and nothing "
				"here runs work items", work_item, priority);
			return true;
		});

	state.redirect(mod, "KeRegisterBugCheckReasonCallback",
		[](vcpu& cpu, emu_object<void> callback_record, const addr_t callback_routine,
			const std::uint32_t reason, const addr_t component) -> bool
		{
			auto& space = *cpu.curr_addr_space();

			const auto base = callback_record.address();
			const auto state_at = base + bugcheck_record_state;
			const auto name = component ? guest::read_string(space, component) : std::string{};

			if (space.read_mem<std::uint8_t>(state_at))
			{
				THREAD_LOG_WARN("KeRegisterBugCheckReasonCallback: record 0x{:X} is already registered",
					base);
				return false;
			}

			space.write_mem<addr_t>(base + bugcheck_record_callback_routine, callback_routine);
			space.write_mem<addr_t>(base + bugcheck_record_component, component);
			space.write_mem<addr_t>(base + bugcheck_record_checksum,
				callback_routine + reason + component);
			space.write_mem<std::uint32_t>(base + bugcheck_record_reason, reason);
			space.write_mem<std::uint8_t>(state_at, bugcheck_record_registered);

			THREAD_LOG_INFO("KeRegisterBugCheckReasonCallback(record=0x{:X}, routine=0x{:X}, reason={}, component='{}') -> true",
				base, callback_routine, reason, name);

			return true;
		});

	state.redirect(mod, "KeDeregisterBugCheckReasonCallback",
		[](vcpu& cpu, emu_object<void> callback_record) -> bool
		{
			auto& space = *cpu.curr_addr_space();
			const auto state_at = callback_record.address() + bugcheck_record_state;

			const bool registered =
				space.read_mem<std::uint8_t>(state_at) == bugcheck_record_registered;

			if (registered)
				space.write_mem<std::uint8_t>(state_at, 0);

			THREAD_LOG_INFO("KeDeregisterBugCheckReasonCallback(record=0x{:X}) -> {}",
				callback_record.address(), registered);

			return registered;
		});

	state.redirect(mod, "ExCreateCallback",
		[st](vcpu& cpu, emu_object<addr_t> callback_object_out,
			emu_object<_OBJECT_ATTRIBUTES> object_attributes,
			const bool create, const bool allow_multiple_callbacks) -> NTSTATUS
		{
			auto& space = *cpu.curr_addr_space();

			const emu_object<_UNICODE_STRING> object_name(space, object_attributes
				? guest_va(object_attributes.field(&_OBJECT_ATTRIBUTES::ObjectName).read())
				: 0);
			const auto name = win::read_unicode_string(object_name);

			const auto narrow_name = narrow_wstring(name);

			
			if (narrow_name.empty() && !create)
			{
				THREAD_LOG_WARN("ExCreateCallback(create=false): no name to open");
				return STATUS_UNSUCCESSFUL;
			}

			const auto key = narrow_name.empty()
				? std::string{}
				: object_namespace_key(narrow_name);

			if (!key.empty())
			{
				if (const auto existing = st->objs.lookup_named_object(key);
					existing && st->objs.get_object<callback_host>(existing))
				{
					callback_object_out.write(existing);

					THREAD_LOG_INFO("ExCreateCallback('{}', create={}) -> 0x{:X} (existing)",
						narrow_name, create, existing);

					return STATUS_SUCCESS;
				}
			}

			auto host = std::make_shared<callback_host>();
			host->allow_multiple = allow_multiple_callbacks;

			const std::vector<std::uint8_t> body(callback_object_size, 0);
			const auto addr = st->objs.create_object(0, body.data(), body.size(),
				std::move(host), prot_rw | prot_supervisor);

			if (!addr)
			{
				THREAD_LOG_ERR("ExCreateCallback: out of memory");
				return STATUS_INSUFFICIENT_RESOURCES;
			}

			const auto list_head = addr + callback_object_list_head;

			space.write_mem<std::uint32_t>(addr, callback_object_signature);
			space.write_mem<addr_t>(list_head, list_head);
			space.write_mem<addr_t>(list_head + sizeof(addr_t), list_head);
			space.write_mem<std::uint8_t>(addr + callback_object_allow_multiple,
				allow_multiple_callbacks ? 1 : 0);

			
			if (!key.empty())
				st->objs.register_named_object(key, addr);

			callback_object_out.write(addr);

			THREAD_LOG_INFO("ExCreateCallback('{}', create={}, allow_multiple={}) -> 0x{:X}",
				narrow_name, create, allow_multiple_callbacks, addr);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "ExRegisterCallback",
		[st](vcpu&, const addr_t callback_object_addr, const addr_t callback_function,
			const addr_t callback_context) -> addr_t
		{
			const auto object = st->objs.get_object<callback_host>(callback_object_addr);

			if (!object)
			{
				THREAD_LOG_WARN("ExRegisterCallback: 0x{:X} is not a callback object",
					callback_object_addr);
				return 0;
			}

			if (!object->registrations.empty() && !object->allow_multiple)
			{
				THREAD_LOG_WARN("ExRegisterCallback: 0x{:X} does not allow multiple callbacks",
					callback_object_addr);
				return 0;
			}

			auto host = std::make_shared<callback_registration_host>();
			host->callback_object_addr = callback_object_addr;
			host->function = callback_function;
			host->context = callback_context;

			const std::uint8_t body[sizeof(addr_t)] = {};
			const auto addr = st->objs.create_object(0, body, sizeof(body),
				std::move(host), prot_rw | prot_supervisor);

			if (!addr)
			{
				THREAD_LOG_ERR("ExRegisterCallback: out of memory");
				return 0;
			}

			object->registrations.push_back({callback_function, callback_context});

			THREAD_LOG_INFO("ExRegisterCallback(object=0x{:X}, function=0x{:X}, context=0x{:X}) -> 0x{:X}",
				callback_object_addr, callback_function, callback_context, addr);

			return addr;
		});

	state.redirect(mod, "ExUnregisterCallback",
		[st](vcpu&, const addr_t callback_registration)
		{
			const auto host = st->objs.get_object<callback_registration_host>(callback_registration);

			if (!host || !host->callback_object_addr)
			{
				THREAD_LOG_WARN("ExUnregisterCallback: 0x{:X} is not a live callback registration",
					callback_registration);
				return;
			}

			const auto object_addr = host->callback_object_addr;
			const auto object = st->objs.get_object<callback_host>(object_addr);

			if (!object)
			{
				THREAD_LOG_WARN("ExUnregisterCallback: 0x{:X} outlived its callback object 0x{:X}",
					callback_registration, object_addr);
				return;
			}

			auto& registrations = object->registrations;

			const auto it = std::ranges::find_if(registrations,
				[&host](const callback_host::registration& entry)
				{
					return entry.function == host->function && entry.context == host->context;
				});

			if (it != registrations.end())
				registrations.erase(it);

			
			
			host->callback_object_addr = 0;

			THREAD_LOG_INFO("ExUnregisterCallback(0x{:X}): function 0x{:X} off object 0x{:X}, "
				"{} left", callback_registration, host->function, object_addr,
				registrations.size());
		});

	auto create_device = [st](vcpu& cpu, emu_object<_DRIVER_OBJECT> driver_object,
		const std::uint32_t device_extension_size, emu_object<_UNICODE_STRING> device_name,
		const std::uint32_t device_type, const std::uint32_t device_characteristics,
		const bool exclusive, emu_object<addr_t> device_object_out) -> NTSTATUS
	{
			if (!driver_object || !device_object_out)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			const auto name = win::read_unicode_string(device_name);

			
			const auto extension_size = (device_extension_size + 7) & ~std::uint32_t{7};
			const auto body_size = sizeof(_DEVICE_OBJECT) + extension_size;

			auto host = std::make_shared<device_host>();
			host->driver_object = driver_object.address();
			host->name = narrow_wstring(name);

			const std::vector<std::uint8_t> body(body_size, 0);
			const auto addr = st->objs.create_object(0, body.data(), body.size(),
				std::move(host), prot_rw | prot_supervisor);

			if (!addr)
			{
				THREAD_LOG_ERR("IoCreateDevice: out of memory for {} bytes", body_size);
				return STATUS_INSUFFICIENT_RESOURCES;
			}

			_DEVICE_OBJECT device{};
			device.Type = io_type_device;
			device.Size = static_cast<unsigned short>(body_size);
			device.ReferenceCount = 1;
			device.DriverObject = guest_ptr<_DRIVER_OBJECT>(driver_object.address());
			device.DeviceType = device_type;
			device.Characteristics = device_characteristics;
			device.StackSize = 1;

			
			device.Flags = do_device_initializing | (exclusive ? do_exclusive : 0);

			if (device_extension_size)
				device.DeviceExtension = guest_ptr<void>(addr + sizeof(_DEVICE_OBJECT));

			auto head = driver_object.field(&_DRIVER_OBJECT::DeviceObject);
			device.NextDevice = head.read();

			emu_object<_DEVICE_OBJECT>(space, addr).write(device);
			head.write(guest_ptr<_DEVICE_OBJECT>(addr));
			device_object_out.write(addr);

			
			
			st->register_device(narrow_wstring(name), addr);

			THREAD_LOG_INFO("IoCreateDevice(driver=0x{:X}, extension_size=0x{:X}, name='{}', type=0x{:X}, characteristics=0x{:X}, exclusive={}) -> 0x{:X}",
				driver_object.address(), device_extension_size, narrow_wstring(name),
				device_type, device_characteristics, exclusive, addr);

			return STATUS_SUCCESS;
		};

	state.redirect(mod, "IoCreateDriver",
		[](vcpu&, [[maybe_unused]] const addr_t driver_name,
			[[maybe_unused]] const addr_t init_routine) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoCreateDriver(0x{:X}, 0x{:X}) -> 0 (stub)", driver_name, init_routine);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoCreateDevice",
		[create_device](vcpu& cpu, emu_object<_DRIVER_OBJECT> driver_object,
			const std::uint32_t device_extension_size,
			emu_object<_UNICODE_STRING> device_name,
			const std::uint32_t device_type, const std::uint32_t device_characteristics,
			const bool exclusive, emu_object<addr_t> device_object_out) -> NTSTATUS
		{
			return create_device(cpu, driver_object, device_extension_size, device_name,
				device_type, device_characteristics, exclusive, device_object_out);
		});

	
	
	state.redirect(mod, "IoCreateDeviceSecure",
		[create_device](vcpu& cpu, emu_object<_DRIVER_OBJECT> driver_object,
			const std::uint32_t device_extension_size, emu_object<_UNICODE_STRING> device_name,
			const std::uint32_t device_type, const std::uint32_t device_characteristics,
			const bool exclusive, [[maybe_unused]] const addr_t default_sddl,
			[[maybe_unused]] const addr_t device_class_guid,
			emu_object<addr_t> device_object_out) -> NTSTATUS
		{
			return create_device(cpu, driver_object, device_extension_size, device_name,
				device_type, device_characteristics, exclusive, device_object_out);
		});

	state.redirect(mod, "IoDeleteDevice",
		[st](vcpu& cpu, emu_object<_DEVICE_OBJECT> device_object)
		{
			if (!device_object)
				return;

			const auto host = st->objs.get_object<device_host>(device_object.address());

			if (!host)
			{
				THREAD_LOG_WARN("IoDeleteDevice: 0x{:X} is not a device object",
					device_object.address());
				return;
			}

			auto& space = *cpu.curr_addr_space();
			const auto next = device_object.field(&_DEVICE_OBJECT::NextDevice).read();

			emu_object<_DRIVER_OBJECT> driver(space, host->driver_object);
			auto link = driver.field(&_DRIVER_OBJECT::DeviceObject);

			while (link.address())
			{
				const auto entry = guest_va(link.read());

				if (!entry)
				{
					THREAD_LOG_WARN("IoDeleteDevice: 0x{:X} is not on driver 0x{:X}'s device list",
						device_object.address(), host->driver_object);
					break;
				}

				if (entry == device_object.address())
				{
					link.write(next);
					break;
				}

				link = emu_object<_DEVICE_OBJECT>(space, entry)
					.field(&_DEVICE_OBJECT::NextDevice);
			}

			st->unregister_device_name(host->name);
			st->objs.dereference_object(device_object.address());

			THREAD_LOG_INFO("IoDeleteDevice(0x{:X})", device_object.address());
		});

	state.redirect(mod, "IoCreateSymbolicLink",
		[st](vcpu&, emu_object<_UNICODE_STRING> symbolic_link_name,
			emu_object<_UNICODE_STRING> device_name) -> NTSTATUS
		{
			const auto link = narrow_wstring(win::read_unicode_string(symbolic_link_name));
			const auto target = narrow_wstring(win::read_unicode_string(device_name));

			st->register_device_link(link, target);

			THREAD_LOG_INFO("IoCreateSymbolicLink('{}' -> '{}')", link, target);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoDeleteSymbolicLink",
		[st](vcpu&, emu_object<_UNICODE_STRING> symbolic_link_name) -> NTSTATUS
		{
			const auto link = narrow_wstring(win::read_unicode_string(symbolic_link_name));

			st->unregister_device_name(link);

			THREAD_LOG_INFO("IoDeleteSymbolicLink('{}')", link);

			return STATUS_SUCCESS;
		});

	
	
	
	state.redirect(mod, "IofCompleteRequest",
		[](vcpu& cpu, const addr_t irp, const std::int8_t priority_boost)
		{
			const emu_object<_IRP> request(*cpu.curr_addr_space(), irp);

			if (!request)
				return;

			const auto stack_count = request.field(&_IRP::StackCount).read();
			request.field(&_IRP::CurrentLocation).write(stack_count + 1);

			const auto io_status = request.field(&_IRP::IoStatus).read();

			THREAD_LOG_INFO("IofCompleteRequest(irp=0x{:X}, priority_boost={}) -> status=0x{:X}, "
				"information={}", irp, priority_boost,
				static_cast<std::uint32_t>(io_status.Status), io_status.Information);
		});

	state.redirect(mod, "IoRegisterShutdownNotification",
		[](vcpu&, emu_object<_DEVICE_OBJECT> device_object) -> NTSTATUS
		{
			if (!device_object)
				return STATUS_INVALID_PARAMETER;

			auto flags = device_object.field(&_DEVICE_OBJECT::Flags);
			flags.write(flags.read() | do_shutdown_registered);

			THREAD_LOG_INFO("IoRegisterShutdownNotification(0x{:X})", device_object.address());

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoUnregisterShutdownNotification",
		[](vcpu&, emu_object<_DEVICE_OBJECT> device_object)
		{
			if (!device_object)
				return;

			auto flags = device_object.field(&_DEVICE_OBJECT::Flags);
			flags.write(flags.read() & ~do_shutdown_registered);

			THREAD_LOG_INFO("IoUnregisterShutdownNotification(0x{:X})", device_object.address());
		});

	state.redirect(mod, "IoRegisterPlugPlayNotification",
		[st](vcpu&, const std::uint32_t event_category,
			const std::uint32_t event_category_flags, const addr_t event_category_data,
			const addr_t driver_object, const addr_t callback_routine,
			const addr_t context, emu_object<addr_t> notification_entry) -> NTSTATUS
		{
			if (!notification_entry)
				return STATUS_INVALID_PARAMETER;

			const auto entry = st->pool.allocate(sizeof(addr_t), pool_tag("PnPN"), true);

			if (!entry)
			{
				THREAD_LOG_ERR("IoRegisterPlugPlayNotification: out of pool");
				return STATUS_INSUFFICIENT_RESOURCES;
			}

			notification_entry.write(entry);

			THREAD_LOG_INFO("IoRegisterPlugPlayNotification(category={}, flags=0x{:X}, data=0x{:X}, driver=0x{:X}, callback=0x{:X}, context=0x{:X}) -> 0x{:X}",
				event_category, event_category_flags, event_category_data, driver_object,
				callback_routine, context, entry);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoUnregisterPlugPlayNotificationEx",
		[st](vcpu&, const addr_t notification_entry) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoUnregisterPlugPlayNotificationEx(0x{:X})", notification_entry);

			st->pool.free(notification_entry);

			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "IoGetDeviceInterfaces",
		[st](vcpu&, const addr_t interface_class_guid,
			const addr_t physical_device_object, const std::uint32_t flags,
			emu_object<addr_t> symbolic_link_list) -> NTSTATUS
		{
			if (!symbolic_link_list)
				return STATUS_INVALID_PARAMETER;

			const auto list = st->pool.allocate(2 * sizeof(char16_t),
				pool_tag("IoDi"), true);

			if (!list)
			{
				THREAD_LOG_ERR("IoGetDeviceInterfaces: out of pool");
				return STATUS_INSUFFICIENT_RESOURCES;
			}

			symbolic_link_list.write(list);

			THREAD_LOG_INFO("IoGetDeviceInterfaces(guid=0x{:X}, pdo=0x{:X}, flags=0x{:X}) -> empty list at 0x{:X}",
				interface_class_guid, physical_device_object, flags, list);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoWMIOpenBlock",
		[](vcpu&, emu_object<_GUID> guid, const std::uint32_t desired_access,
			emu_object<addr_t> data_block_object) -> NTSTATUS
		{
			const auto g = guid ? guid.read() : _GUID{};

			THREAD_LOG_WARN("IoWMIOpenBlock({{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}, access=0x{:X}, out=0x{:X}): no WMI block is registered",
				g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
				g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7],
				desired_access, data_block_object.address());

			return STATUS_WMI_GUID_NOT_FOUND;
		});

	state.redirect(mod, "HalAcpiGetTableEx",
		[](vcpu&, const addr_t loader_block, const std::uint32_t signature,
			const std::uint32_t oem_id, const std::uint32_t oem_table_id) -> addr_t
		{
			
			const char name[5] = {
				static_cast<char>(signature & 0xFF),
				static_cast<char>((signature >> 8) & 0xFF),
				static_cast<char>((signature >> 16) & 0xFF),
				static_cast<char>((signature >> 24) & 0xFF),
				'\0'
			};

			THREAD_LOG_WARN("HalAcpiGetTableEx(loader_block=0x{:X}, signature='{}', oem_id=0x{:X}, oem_table_id=0x{:X}): there is no ACPI here",
				loader_block, name, oem_id, oem_table_id);

			return 0;
		});

	const auto acpi_tables = std::make_shared<std::map<std::uint32_t, addr_t>>();

	state.redirect(mod, "HalpAcpiGetTable",
		[st, acpi_tables](vcpu& cpu, const std::uint32_t signature, const addr_t oem_id,
			const addr_t oem_table_id) -> addr_t
		{
			const char name[5] = {
				static_cast<char>(signature & 0xFF),
				static_cast<char>((signature >> 8) & 0xFF),
				static_cast<char>((signature >> 16) & 0xFF),
				static_cast<char>((signature >> 24) & 0xFF),
				'\0'
			};

			if (const auto it = acpi_tables->find(signature); it != acpi_tables->end())
				return it->second;

			auto& space = *cpu.curr_addr_space();
			constexpr std::size_t table_size = 36;
			const auto table = st->kernel_space().alloc(table_size,
				prot_rw | prot_supervisor);

			if (!table)
				return 0;

			std::vector<std::uint8_t> bytes(table_size, 0);
			std::memcpy(bytes.data(), name, 4);
			const auto length = static_cast<std::uint32_t>(table_size);
			std::memcpy(bytes.data() + 4, &length, sizeof(length));
			bytes[8] = 2;
			std::memcpy(bytes.data() + 10, "KERNEL", 6);
			std::memcpy(bytes.data() + 16, name, 4);
			const std::uint32_t one = 1;
			std::memcpy(bytes.data() + 24, &one, sizeof(one));
			std::memcpy(bytes.data() + 28, "KMUL", 4);
			std::memcpy(bytes.data() + 32, &one, sizeof(one));

			std::uint8_t sum = 0;

			for (const auto b : bytes)
				sum = static_cast<std::uint8_t>(sum + b);

			bytes[9] = static_cast<std::uint8_t>(0 - sum);
			space.write_mem(table, bytes.data(), bytes.size());
			(*acpi_tables)[signature] = table;

			THREAD_LOG_INFO("HalpAcpiGetTable(signature='{}', oem_id=0x{:X}, oem_table_id=0x{:X}) "
				"-> minimal table at 0x{:X} ({} bytes)", name, oem_id, oem_table_id, table,
				table_size);

			return table;
		});

	
	state.redirect(mod, "HalGetBusDataByOffset",
		[](vcpu&, const std::uint32_t bus_data_type, const std::uint32_t bus_number,
			const std::uint32_t slot_number, const addr_t buffer,
			const std::uint32_t offset, const std::uint32_t length) -> std::uint32_t
		{
			THREAD_LOG_WARN("HalGetBusDataByOffset(type={}, bus={}, slot={}, buffer=0x{:X}, offset={}, length={}): no bus -> 0 bytes",
				bus_data_type, bus_number, slot_number, buffer, offset, length);

			return 0;
		});

	
	state.redirect(mod, "HalPutDmaAdapter",
		[st](vcpu&, const addr_t dma_adapter)
		{
			THREAD_LOG_INFO("HalPutDmaAdapter(0x{:X})", dma_adapter);
			st->objs.dereference_object(dma_adapter);
		});

	const auto create_token_handle = [st](const std::uint64_t access) -> std::uint64_t
	{
		const std::uint64_t body[4] = { 0xffffffff00000001ULL, 0, 0, 0 };
		const auto addr = st->objs.create_object(0, body, sizeof(body), {},
			prot_rw | prot_supervisor);

		return addr ? st->sys_proc->handle_table().create_handle(addr, access) : 0;
	};

	state.redirect_ntzw(mod, "OpenProcessTokenEx",
		[create_token_handle](vcpu&, const std::uint64_t process_handle,
			const std::uint32_t desired_access, const std::uint32_t handle_attributes,
			emu_object<std::uint64_t> token_handle) -> NTSTATUS
		{
			if (!token_handle)
				return STATUS_INVALID_PARAMETER;

			const auto handle = create_token_handle(desired_access);

			if (!handle)
				return STATUS_INSUFFICIENT_RESOURCES;

			token_handle.write(handle);

			THREAD_LOG_INFO("ZwOpenProcessTokenEx(process=0x{:X}, access=0x{:X}, attrs=0x{:X}) -> handle=0x{:X}",
				process_handle, desired_access, handle_attributes, handle);
			return STATUS_SUCCESS;
		});

	state.redirect_ntzw(mod, "DuplicateToken",
		[create_token_handle](vcpu&, const std::uint64_t existing_handle,
			const std::uint32_t desired_access, const addr_t object_attributes,
			const bool effective_only, const std::uint32_t token_type,
			emu_object<std::uint64_t> new_token_handle) -> NTSTATUS
		{
			if (!new_token_handle)
				return STATUS_INVALID_PARAMETER;

			const auto handle = create_token_handle(desired_access);

			if (!handle)
				return STATUS_INSUFFICIENT_RESOURCES;

			new_token_handle.write(handle);

			THREAD_LOG_INFO("ZwDuplicateToken(existing=0x{:X}, access=0x{:X}, effective={}, type={}) -> handle=0x{:X}",
				existing_handle, desired_access, effective_only, token_type, handle);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "SeQueryInformationToken",
		[st](vcpu& cpu, const addr_t token, const std::uint32_t token_information_class,
			emu_object<addr_t> token_information) -> NTSTATUS
		{
			if (!token_information)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();

			if (token_information_class == token_integrity_level)
			{
				constexpr auto size = sizeof(_SID_AND_ATTRIBUTES) + sizeof(_SID);
				const auto buffer = st->pool.allocate(size, pool_tag("Se  "), true);

				if (!buffer)
					return STATUS_INSUFFICIENT_RESOURCES;

				const auto sid_addr = buffer + sizeof(_SID_AND_ATTRIBUTES);

				_SID sid{};
				sid.Revision = 1;
				sid.SubAuthorityCount = 1;
				sid.IdentifierAuthority.Value[5] = security_mandatory_label_authority;
				sid.SubAuthority[0] = security_mandatory_high_rid;

				emu_object<_SID>(space, sid_addr).write(sid);

				_SID_AND_ATTRIBUTES label{};
				label.Sid = guest_ptr<void>(sid_addr);
				label.Attributes = se_group_integrity;

				emu_object<_SID_AND_ATTRIBUTES>(space, buffer).write(label);
				token_information.write(buffer);

				THREAD_LOG_INFO("SeQueryInformationToken(token=0x{:X}, TokenIntegrityLevel) -> 0x{:X} (S-1-16-{})",
					token, buffer, security_mandatory_high_rid);

				return STATUS_SUCCESS;
			}

			if (token_information_class == token_privileges)
			{
				const auto buffer = st->pool.allocate(sizeof(std::uint32_t),
					pool_tag("Se  "), true);

				if (!buffer)
					return STATUS_INSUFFICIENT_RESOURCES;

				token_information.write(buffer);

				THREAD_LOG_INFO("SeQueryInformationToken(token=0x{:X}, TokenPrivileges) -> 0x{:X} (count=0)",
					token, buffer);

				return STATUS_SUCCESS;
			}

			THREAD_LOG_WARN("SeQueryInformationToken(token=0x{:X}, class={}): unhandled class",
				token, token_information_class);

			return STATUS_INVALID_INFO_CLASS;
		});

	state.redirect(mod, "SeRegisterImageVerificationCallback",
		[st](vcpu&, const std::uint32_t callback_type, const std::uint32_t callback_subtype,
			const addr_t callback_function, const addr_t callback_context,
			const addr_t reserved, emu_object<addr_t> callback_handle) -> NTSTATUS
		{
			if (callback_type != image_verification_driver_info
				&& callback_type != image_verification_block_info)
				return STATUS_INVALID_PARAMETER_1;

			if (callback_subtype != image_verification_subtype(
					static_cast<image_verification_type>(callback_type)))
				return STATUS_INVALID_PARAMETER_2;

			if (reserved)
				return STATUS_INVALID_PARAMETER_5;

			auto host = std::make_shared<callback_registration_host>();

			const std::uint8_t body[sizeof(addr_t)] = {};
			const auto handle = st->objs.create_object(0, body, sizeof(body),
				std::move(host), prot_rw | prot_supervisor);

			if (!handle)
				return STATUS_NO_MEMORY;

			callback_handle.write(handle);

			THREAD_LOG_INFO("SeRegisterImageVerificationCallback(type={}, subtype={}, function=0x{:X}, context=0x{:X}) -> 0x{:X}",
				callback_type, callback_subtype, callback_function, callback_context, handle);

			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "ObReferenceObjectByName",
		[](vcpu&, emu_object<_UNICODE_STRING> object_name, const std::uint32_t attributes,
			const addr_t access_state, const std::uint32_t desired_access,
			const addr_t object_type, const std::uint8_t access_mode,
			const addr_t parse_context, emu_object<addr_t> object) -> NTSTATUS
		{
			if (object)
				object.write(0);

			const auto name = win::read_unicode_string(object_name);

			if (name.empty())
				return STATUS_OBJECT_NAME_INVALID;

			THREAD_LOG_WARN("ObReferenceObjectByName('{}', attributes=0x{:X}, desired_access=0x{:X}, type=0x{:X}, access_mode={}, parse_context=0x{:X}): nothing here has a name",
				narrow_wstring(name), attributes, desired_access, object_type,
				access_mode, parse_context);

			return STATUS_OBJECT_NAME_NOT_FOUND;
		});

	state.redirect(mod, "RtlPcToFileHeader",
		[st](vcpu& cpu, const addr_t pc_value, emu_object<addr_t> base_of_image) -> addr_t
		{
			const auto t = cpu.thread();
			auto proc = t ? t->proc() : nullptr;

			if (!proc)
				proc = st->sys_proc;

			auto m = proc->find_module_by_addr(pc_value);

			
			
			if (!m && proc != st->sys_proc)
				m = st->sys_proc->find_module_by_addr(pc_value);

			const addr_t base = m ? m->addr : 0;

			
			base_of_image.write(base);

			THREAD_LOG_INFO("RtlPcToFileHeader(pc=0x{:X}) -> 0x{:X} ({})",
				pc_value, base, m ? m->name : "no module");

			return base;
		});

	
	
	state.redirect(mod, "KeIpiGenericCall",
		[st](vcpu& cpu, const addr_t broadcast_function,
			const std::uint64_t context) -> std::uint64_t
		{
			if (!broadcast_function)
			{
				THREAD_LOG_ERR("KeIpiGenericCall: null broadcast function");
				return 0;
			}

			auto* const emulator = st->emulator();
			const auto self = cpu.id();
			const auto count = cpu.emu()->cpus().size();

			THREAD_LOG_INFO("KeIpiGenericCall(0x{:X}, context=0x{:X}) on {} cpu(s)",
				broadcast_function, context, count);

			const std::uint64_t args[] = { context };
			const auto old_irql = emulator ? emulator->set_irql(cpu, ipi_level) : passive_level;

			const auto* const own = emulator ? st->per_cpu(self) : nullptr;

			std::uint64_t result = 0;

			for (std::size_t id = 0; id < count; ++id)
			{
				if (const auto* const target = own ? st->per_cpu(id) : nullptr)
					emulator->set_pcr(cpu, target->address());

				const auto value = st->calls.call(cpu, broadcast_function, args);

				
				if (id == self)
					result = value;
			}

			if (own)
				emulator->set_pcr(cpu, own->address());

			if (emulator)
				emulator->set_irql(cpu, old_irql);

			return result;
		});

	
	
	
	
	state.redirect(mod, "KeCapturePersistentThreadState",
		[st, m = &mod](vcpu& cpu, const addr_t context, const addr_t thread,
			const std::uint32_t bugcheck_code, const std::uint64_t p1, const std::uint64_t p2,
			const std::uint64_t p3, const std::uint64_t p4, const addr_t buffer) -> std::uint32_t
		{
			THREAD_LOG_INFO("KeCapturePersistentThreadState(context=0x{:X}, thread=0x{:X}, "
				"bugcheck=0x{:X}, params=[0x{:X}, 0x{:X}, 0x{:X}, 0x{:X}], buffer=0x{:X})",
				context, thread, bugcheck_code, p1, p2, p3, p4, buffer);

			if (!buffer)
				return 0;

			auto& space = *cpu.curr_addr_space();

			std::vector<std::uint8_t> dump(dump_buffer_size, 0);
			auto* const buf = dump.data();

			const auto put32 = [buf](const std::size_t at, const std::uint32_t v)
			{
				std::memcpy(buf + at, &v, sizeof(v));
			};

			const auto put64 = [buf](const std::size_t at, const std::uint64_t v)
			{
				std::memcpy(buf + at, &v, sizeof(v));
			};

			put32(0, dump_signature);
			put32(4, dump_valid_dump);
			put32(8, dump_free_build);
			put32(12, st->nt_build_number);

			const auto owner = thread
				? thread
				: (cpu.thread() ? std::dynamic_pointer_cast<win_thread>(cpu.thread())->ethread()
					.address() : 0);

			if (owner)
			{
				const auto process = space.read_mem<addr_t>(owner
					+ offsetof(_KTHREAD, ApcState) + offsetof(_KAPC_STATE, Process));

				if (process)
					put64(16, space.read_mem<std::uint64_t>(process
						+ offsetof(_KPROCESS, DirectoryTableBase)) & ~0xFFFull);
			}

			if (const auto pfn = m->find_symbol("MmPfnDatabase"))
				put64(24, space.read_mem<std::uint64_t>(*pfn));

			put64(32, st->loaded_module_list.address());
			put64(40, st->active_process_list.address());

			put32(48, win_target::image_machine);
			put32(52, static_cast<std::uint32_t>(cpu.emu()->cpus().size()));

			put32(56, bugcheck_code);
			put64(64, p1);
			put64(72, p2);
			put64(80, p3);
			put64(88, p4);

			
			
			
			if (const auto kdbg = m->find_symbol("KdDebuggerDataBlock"))
			{
				put64(128, *kdbg);

				space.read_mem(*kdbg, buf + dump_debugger_data_off, kdbg_block_size);

				put32(triage_debugger_data_off, dump_debugger_data_off);
				put32(triage_debugger_data_size, kdbg_block_size);
			}

			if (context)
			{
				space.read_mem(context, buf + dump_context_off, sizeof(_CONTEXT));
				put64(dump_context_pc_off,
					space.read_mem<std::uint64_t>(context + win_target::context_pc_offset));
			}

			put32(3840, static_cast<std::uint32_t>(win::status_breakpoint));
			put32(3844, 1);
			put32(3992, 4);
			put64(4000, dump_buffer_size);
			put32(4152, 0x82);
			put32(4176, 24);

			
			const auto shared = st->kuser_shared_data.address();
			space.read_mem(shared + 0x14, buf + 4008, 4);
			space.read_mem(shared + 0x18, buf + 4012, 4);
			space.read_mem(shared + 0x08, buf + 4144, 4);
			space.read_mem(shared + 0x0C, buf + 4148, 4);

			put32(8196, dump_buffer_size);
			put32(8200, dump_buffer_size - 4);
			put32(8204, dump_context_off);
			put32(8208, 3840);

			put32(dump_buffer_size - 4, dump_end_signature);

			space.write_mem(buffer, buf, dump.size());

			THREAD_LOG_INFO("KeCapturePersistentThreadState: wrote 0x{:X} bytes to 0x{:X}",
				dump_buffer_size, buffer);

			return dump_buffer_size;
		});

	state.redirect_ntzw(mod, "TraceEvent",
		[](vcpu&, const std::uint64_t trace_handle, const std::uint32_t flags,
			const std::uint32_t field_size, const addr_t fields) -> NTSTATUS
		{
			THREAD_LOG_INFO("NtTraceEvent(handle=0x{:X}, flags=0x{:X}, fields=0x{:X}/{}): "
				"nothing consumes a trace, so the event is dropped",
				trace_handle, flags, fields, field_size);

			return STATUS_SUCCESS;
		});

	state.redirect_ntzw(mod, "TraceControl",
		[](vcpu&, const std::uint32_t function_code, const addr_t in_buffer,
			const std::uint32_t in_length, const addr_t out_buffer,
			const std::uint32_t out_length, emu_object<std::uint32_t> return_length) -> NTSTATUS
		{
			if (return_length)
				return_length.write(0);

			THREAD_LOG_WARN("NtTraceControl(function={}, in=0x{:X}/{}, out=0x{:X}/{}): there is "
				"no trace session here to control, so nothing was returned",
				function_code, in_buffer, in_length, out_buffer, out_length);

			return STATUS_SUCCESS;
		});

	state.redirect_ntzw(mod, "ManageHotPatch",
		[](vcpu&, const std::uint32_t information_class, const addr_t buffer,
			const std::uint32_t length, emu_object<std::uint32_t> return_length) -> NTSTATUS
		{
			if (return_length)
				return_length.write(0);

			THREAD_LOG_WARN("NtManageHotPatch(class={}, buffer=0x{:X}/{}): nothing here is hot "
				"patchable", information_class, buffer, length);

			return STATUS_NOT_SUPPORTED;
		});

	state.redirect_ntzw(mod, "RaiseHardError",
		[](vcpu& cpu, const NTSTATUS error_status, const std::uint32_t parameter_count,
			const std::uint32_t unicode_string_mask, const addr_t parameters,
			const std::uint32_t valid_response_options,
			emu_object<std::uint32_t> response) -> NTSTATUS
		{
			auto& space = *cpu.curr_addr_space();

			THREAD_LOG_ERR("NtRaiseHardError(status=0x{:X}, parameters={}, mask=0x{:X}, "
				"responses=0x{:X})", error_status, parameter_count, unicode_string_mask,
				valid_response_options);

			for (std::uint32_t i = 0; parameters && i < parameter_count && i < 32; ++i)
			{
				const auto value = space.read_mem<addr_t>(parameters + i * sizeof(addr_t));

				if ((unicode_string_mask >> i) & 1)
				{
					const emu_object<_UNICODE_STRING> str(space, value);

					THREAD_LOG_ERR("  parameter[{}] = '{}'", i,
						narrow_wstring(win::read_unicode_string(str)));
				}
				else
				{
					THREAD_LOG_ERR("  parameter[{}] = 0x{:X}", i, value);
				}
			}

			
			if (response)
				response.write(1);

			return STATUS_SUCCESS;
		});

	state.redirect_ntzw(mod, "ApphelpCacheControl",
		[](vcpu&, const std::uint32_t service_class, const addr_t data) -> NTSTATUS
		{
			THREAD_LOG_WARN("NtApphelpCacheControl(class={}, data=0x{:X}): there is no shim "
				"cache here", service_class, data);

			return STATUS_SUCCESS;
		});

	
	state.redirect_ntzw(mod, "QueryWnfStateNameInformation",
		[](vcpu&, const addr_t state_name, const std::uint32_t name_information_class,
			const addr_t explicit_scope, const addr_t information_buffer,
			const std::uint32_t information_buffer_size) -> NTSTATUS
		{
			THREAD_LOG_WARN("NtQueryWnfStateNameInformation(name=0x{:X}, class={}, scope=0x{:X}, "
				"buffer=0x{:X}/{}): nothing here publishes a state name",
				state_name, name_information_class, explicit_scope, information_buffer,
				information_buffer_size);

			return STATUS_OBJECT_NAME_NOT_FOUND;
		});

	state.redirect_ntzw(mod, "QueryWnfStateData",
		[](vcpu&, const addr_t state_name, const addr_t type_id,
			const addr_t explicit_scope, emu_object<std::uint32_t> change_stamp,
			const addr_t buffer, emu_object<std::uint32_t> buffer_size) -> NTSTATUS
		{
			if (change_stamp)
				change_stamp.write(0);

			if (buffer_size)
				buffer_size.write(0);

			THREAD_LOG_WARN("NtQueryWnfStateData(name=0x{:X}, type=0x{:X}, scope=0x{:X}, "
				"buffer=0x{:X}): nothing here publishes a state name",
				state_name, type_id, explicit_scope, buffer);

			return STATUS_OBJECT_NAME_NOT_FOUND;
		});

	state.redirect_ntzw(mod, "QuerySecurityAttributesToken",
		[](vcpu&, const std::uint64_t token_handle, const addr_t attributes,
			const std::uint32_t attribute_count, const addr_t buffer,
			const std::uint32_t length, emu_object<std::uint32_t> return_length) -> NTSTATUS
		{
			if (return_length)
				return_length.write(0);

			THREAD_LOG_WARN("NtQuerySecurityAttributesToken(handle=0x{:X}, attributes=0x{:X}/{}, "
				"buffer=0x{:X}/{}): nothing here carries a token",
				token_handle, attributes, attribute_count, buffer, length);

			return STATUS_INVALID_HANDLE;
		});

	
	state.redirect_ntzw(mod, "QuerySystemEnvironmentValueEx",
		[](vcpu&, emu_object<_UNICODE_STRING> variable_name, emu_object<void> vendor_guid,
			[[maybe_unused]] const addr_t value, emu_object<std::uint32_t> value_length,
			[[maybe_unused]] emu_object<std::uint32_t> attributes) -> NTSTATUS
		{
			if (value_length)
				value_length.write(0);

			THREAD_LOG_WARN("NtQuerySystemEnvironmentValueEx('{}', guid=0x{:X}): no uefi "
				"firmware to read from",
				narrow_wstring(win::read_unicode_string(variable_name)), vendor_guid.address());

			return STATUS_NOT_IMPLEMENTED;
		});

	state.redirect_ntzw(mod, "QueryLicenseValue",
		[](vcpu&, emu_object<_UNICODE_STRING> value_name, emu_object<std::uint32_t> type,
			[[maybe_unused]] const addr_t data, const std::uint32_t data_size,
			emu_object<std::uint32_t> return_length) -> NTSTATUS
		{
			if (return_length)
				return_length.write(0);

			if (type)
				type.write(0);

			THREAD_LOG_WARN("NtQueryLicenseValue('{}', buffer={} bytes): nothing here holds "
				"licence values",
				narrow_wstring(win::read_unicode_string(value_name)), data_size);

			return STATUS_OBJECT_NAME_NOT_FOUND;
		});

	
	
	state.redirect(mod, "DbgPrompt",
		[st](vcpu& cpu, const addr_t prompt, const addr_t response,
			const std::uint32_t length) -> std::uint32_t
		{
			auto& space = *cpu.curr_addr_space();
			const auto text = prompt ? guest::read_string(space, prompt) : std::string{};

			THREAD_LOG_WARN("DbgPrompt('{}', response=0x{:X}, length={})",
				text, response, length);

			auto* emulator = st->emulator();

			if (emulator && emulator->handle_exception(cpu, cpu_exception::breakpoint))
			{
				THREAD_LOG_WARN("DbgPrompt: the breakpoint was handled, so the call does not return");
				return 0;
			}

			THREAD_LOG_WARN("DbgPrompt: nothing handled the breakpoint -> 0 bytes");

			return 0;
		});

	

	state.redirect(mod, "RtlCreateSecurityDescriptor",
		[](vcpu& cpu, const addr_t descriptor, const std::uint32_t revision) -> NTSTATUS
		{
			if (!descriptor || revision != security_descriptor_revision)
				return STATUS_INVALID_PARAMETER;

			_SECURITY_DESCRIPTOR d{};
			d.Revision = security_descriptor_revision;
			emu_object<_SECURITY_DESCRIPTOR>(*cpu.curr_addr_space(), descriptor).write(d);

			THREAD_LOG_INFO("RtlCreateSecurityDescriptor(0x{:X}, {}) -> 0", descriptor, revision);
			return STATUS_SUCCESS;
		});

	const auto set_descriptor_pointer = [](vcpu& cpu, const addr_t descriptor, const addr_t acl,
		const std::uint16_t present_bit, const std::uint16_t defaulted_bit,
		const bool present, const bool defaulted, const char* const what) -> NTSTATUS
	{
		if (!descriptor)
			return STATUS_INVALID_PARAMETER;

		auto& space = *cpu.curr_addr_space();
		emu_object<_SECURITY_DESCRIPTOR> obj(space, descriptor);
		auto d = obj.read();

		if (d.Revision != security_descriptor_revision)
			return STATUS_INVALID_PARAMETER;

		if (d.Control & se_self_relative)
			return STATUS_INVALID_PARAMETER;

		if (present)
			d.Control |= present_bit;
		else
			d.Control &= static_cast<std::uint16_t>(~present_bit);

		if (defaulted)
			d.Control |= defaulted_bit;
		else
			d.Control &= static_cast<std::uint16_t>(~defaulted_bit);

		if (std::strcmp(what, "dacl") == 0)
			d.Dacl = reinterpret_cast<_ACL*>(static_cast<std::uintptr_t>(present ? acl : 0));
		else if (std::strcmp(what, "sacl") == 0)
			d.Sacl = reinterpret_cast<_ACL*>(static_cast<std::uintptr_t>(present ? acl : 0));
		else if (std::strcmp(what, "owner") == 0)
			d.Owner = reinterpret_cast<void*>(static_cast<std::uintptr_t>(acl));
		else if (std::strcmp(what, "group") == 0)
			d.Group = reinterpret_cast<void*>(static_cast<std::uintptr_t>(acl));

		obj.write(d);
		return STATUS_SUCCESS;
	};

	state.redirect(mod, "RtlSetDaclSecurityDescriptor",
		[set_descriptor_pointer](vcpu& cpu, const addr_t descriptor, const std::uint8_t present,
			const addr_t dacl, const std::uint8_t defaulted) -> NTSTATUS
		{
			const auto status = set_descriptor_pointer(cpu, descriptor, dacl,
				se_dacl_present, se_dacl_defaulted, present != 0, defaulted != 0, "dacl");

			THREAD_LOG_INFO("RtlSetDaclSecurityDescriptor(0x{:X}, present={}, dacl=0x{:X}, defaulted={}) -> {}",
				descriptor, present, dacl, defaulted, status);
			return status;
		});

	state.redirect(mod, "RtlSetSaclSecurityDescriptor",
		[set_descriptor_pointer](vcpu& cpu, const addr_t descriptor, const std::uint8_t present,
			const addr_t sacl, const std::uint8_t defaulted) -> NTSTATUS
		{
			const auto status = set_descriptor_pointer(cpu, descriptor, sacl,
				se_sacl_present, se_sacl_defaulted, present != 0, defaulted != 0, "sacl");

			THREAD_LOG_INFO("RtlSetSaclSecurityDescriptor(0x{:X}, present={}, sacl=0x{:X}, defaulted={}) -> {}",
				descriptor, present, sacl, defaulted, status);
			return status;
		});

	state.redirect(mod, "RtlSetOwnerSecurityDescriptor",
		[set_descriptor_pointer](vcpu& cpu, const addr_t descriptor, const addr_t owner,
			const std::uint8_t defaulted) -> NTSTATUS
		{
			const auto status = set_descriptor_pointer(cpu, descriptor, owner,
				0, se_owner_defaulted, true, defaulted != 0, "owner");

			THREAD_LOG_INFO("RtlSetOwnerSecurityDescriptor(0x{:X}, owner=0x{:X}, defaulted={}) -> {}",
				descriptor, owner, defaulted, status);
			return status;
		});

	state.redirect(mod, "RtlSetGroupSecurityDescriptor",
		[set_descriptor_pointer](vcpu& cpu, const addr_t descriptor, const addr_t group,
			const std::uint8_t defaulted) -> NTSTATUS
		{
			const auto status = set_descriptor_pointer(cpu, descriptor, group,
				0, se_group_defaulted, true, defaulted != 0, "group");

			THREAD_LOG_INFO("RtlSetGroupSecurityDescriptor(0x{:X}, group=0x{:X}, defaulted={}) -> {}",
				descriptor, group, defaulted, status);
			return status;
		});

	state.redirect(mod, "RtlCreateAcl",
		[](vcpu& cpu, const addr_t acl, const std::uint32_t acl_length,
			const std::uint32_t revision) -> NTSTATUS
		{
			if (!acl || acl_length < acl_header_size || (acl_length - acl_header_size) % 4 != 0)
				return STATUS_INVALID_ACL;

			if (!valid_acl_revision(revision))
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			space.write_mem<std::uint8_t>(acl + 0, static_cast<std::uint8_t>(revision));
			space.write_mem<std::uint8_t>(acl + 1, 0);
			space.write_mem<std::uint16_t>(acl + 2, static_cast<std::uint16_t>(acl_length));
			space.write_mem<std::uint16_t>(acl + 4, 0);
			space.write_mem<std::uint16_t>(acl + 6, 0);

			THREAD_LOG_INFO("RtlCreateAcl(0x{:X}, {}, rev={}) -> 0", acl, acl_length, revision);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlLengthSid",
		[](vcpu& cpu, const addr_t sid) -> std::uint32_t
		{
			if (!sid)
				return 0;

			const auto length = sid_length(*cpu.curr_addr_space(), sid);
			THREAD_LOG_INFO("RtlLengthSid(0x{:X}) -> {}", sid, length);
			return length;
		});

	state.redirect(mod, "RtlAddAccessAllowedAce",
		[](vcpu& cpu, const addr_t acl, const std::uint32_t revision, const std::uint32_t mask,
			const addr_t sid) -> NTSTATUS
		{
			const auto status = add_ace(cpu, acl, revision, 0, 0, mask, sid);

			THREAD_LOG_INFO("RtlAddAccessAllowedAce(0x{:X}, rev={}, mask=0x{:X}, sid=0x{:X}) -> {}",
				acl, revision, mask, sid, status);
			return status;
		});

	state.redirect(mod, "RtlAddAccessAllowedAceEx",
		[](vcpu& cpu, const addr_t acl, const std::uint32_t revision, const std::uint32_t flags,
			const std::uint32_t mask, const addr_t sid) -> NTSTATUS
		{
			const auto status = add_ace(cpu, acl, revision, 0,
				static_cast<std::uint8_t>(flags), mask, sid);

			THREAD_LOG_INFO("RtlAddAccessAllowedAceEx(0x{:X}, rev={}, flags=0x{:X}, mask=0x{:X}, "
				"sid=0x{:X}) -> {}", acl, revision, flags, mask, sid, status);
			return status;
		});

	state.redirect(mod, "RtlAddMandatoryAce",
		[](vcpu& cpu, const addr_t acl, const std::uint32_t revision, const std::uint32_t flags,
			const addr_t sid, const std::uint32_t ace_type, const std::uint32_t mask) -> NTSTATUS
		{
			const auto status = add_ace(cpu, acl, revision, static_cast<std::uint8_t>(ace_type),
				static_cast<std::uint8_t>(flags), mask, sid);

			THREAD_LOG_INFO("RtlAddMandatoryAce(0x{:X}, rev={}, flags=0x{:X}, sid=0x{:X}, type={}, mask=0x{:X}) -> {}",
				acl, revision, flags, sid, ace_type, mask, status);
			return status;
		});

	state.redirect_ntzw(mod, "SetSecurityObject",
		[](vcpu&, const std::uint64_t handle, const std::uint32_t security_information,
			const addr_t security_descriptor) -> NTSTATUS
		{
			THREAD_LOG_INFO("ZwSetSecurityObject(handle=0x{:X}, info=0x{:X}, descriptor=0x{:X}) -> 0",
				handle, security_information, security_descriptor);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "SeTokenFromAccessInformation",
		[](vcpu&, const addr_t access_state, const addr_t token, const std::uint32_t length,
			const addr_t return_length) -> NTSTATUS
		{
			THREAD_LOG_INFO("SeTokenFromAccessInformation(access=0x{:X}, token=0x{:X}, length={}, "
				"return=0x{:X}): no access state here -> 0",
				access_state, token, length, return_length);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "ObSetSecurityObjectByPointer",
		[](vcpu&, const addr_t object, const std::uint32_t security_information,
			const addr_t descriptor) -> NTSTATUS
		{
			THREAD_LOG_INFO("ObSetSecurityObjectByPointer(obj=0x{:X}, info=0x{:X}, sd=0x{:X}) -> 0",
				object, security_information, descriptor);
			return STATUS_SUCCESS;
		});

	
	
	
	
	state.redirect(mod, "RtlIsStateSeparationEnabled",
		[]() -> bool
		{
			return false;
		});

	state.redirect(mod, "RtlQueryFeatureConfigurationChangeStamp",
		[](vcpu&) -> std::uint64_t
		{
			THREAD_LOG_INFO("RtlQueryFeatureConfigurationChangeStamp() -> 1");
			return 1;
		});

	state.redirect(mod, "RtlQueryFeatureConfiguration",
		[](vcpu& cpu, const std::uint32_t feature_id, const std::uint32_t type,
			const addr_t change_stamp, const addr_t configuration) -> NTSTATUS
		{
			auto& space = *cpu.curr_addr_space();

			if (change_stamp)
				space.write_mem<std::uint64_t>(change_stamp, 1);

			
			if (configuration)
			{
				space.write_mem<std::uint32_t>(configuration + 0, 0);
				space.write_mem<std::uint32_t>(configuration + 4, 0);
			}

			THREAD_LOG_INFO("RtlQueryFeatureConfiguration(id=0x{:X}, type={}, stamp=0x{:X}, config=0x{:X}) -> 0",
				feature_id, type, change_stamp, configuration);
			return STATUS_SUCCESS;
		});

	const auto feature_ok = [](vcpu&, const char* const what,
		const std::uint64_t a0, const std::uint64_t a1) -> NTSTATUS
	{
		THREAD_LOG_INFO("{}(0x{:X}, 0x{:X}) -> 0", what, a0, a1);
		return STATUS_SUCCESS;
	};

	state.redirect(mod, "RtlRegisterFeatureConfigurationChangeNotification",
		[feature_ok](vcpu& cpu, const std::uint64_t a0, const std::uint64_t a1,
			const std::uint64_t, const std::uint64_t) -> NTSTATUS
		{
			return feature_ok(cpu, "RtlRegisterFeatureConfigurationChangeNotification", a0, a1);
		});

	state.redirect(mod, "RtlUnregisterFeatureConfigurationChangeNotification",
		[feature_ok](vcpu& cpu, const std::uint64_t subscription) -> NTSTATUS
		{
			return feature_ok(cpu, "RtlUnregisterFeatureConfigurationChangeNotification", subscription, 0);
		});

	state.redirect(mod, "RtlRegisterFeatureUsageProvider",
		[feature_ok](vcpu& cpu, const std::uint64_t a0, const std::uint64_t a1,
			const std::uint64_t, const std::uint64_t) -> NTSTATUS
		{
			return feature_ok(cpu, "RtlRegisterFeatureUsageProvider", a0, a1);
		});

	state.redirect(mod, "RtlUnregisterFeatureUsageProvider",
		[feature_ok](vcpu& cpu, const std::uint64_t provider) -> NTSTATUS
		{
			return feature_ok(cpu, "RtlUnregisterFeatureUsageProvider", provider, 0);
		});

	state.redirect(mod, "RtlArmFeatureUsageProviderFlushNotification",
		[feature_ok](vcpu& cpu, const std::uint64_t a0, const std::uint64_t a1) -> NTSTATUS
		{
			return feature_ok(cpu, "RtlArmFeatureUsageProviderFlushNotification", a0, a1);
		});

	state.redirect(mod, "RtlNotifyFeatureUsage",
		[feature_ok](vcpu& cpu, const std::uint64_t a0, const std::uint64_t a1,
			const std::uint64_t, const std::uint64_t) -> NTSTATUS
		{
			return feature_ok(cpu, "RtlNotifyFeatureUsage", a0, a1);
		});

	state.redirect(mod, "RtlRecordFeatureUsage",
		[feature_ok](vcpu& cpu, const std::uint64_t a0, const std::uint64_t a1,
			const std::uint64_t, const std::uint64_t) -> NTSTATUS
		{
			return feature_ok(cpu, "RtlRecordFeatureUsage", a0, a1);
		});

	
	
	
	state.redirect(mod, "EtwRegister",
		[st](vcpu&, const addr_t provider_id, const addr_t enable_callback,
			const addr_t callback_context, emu_object<std::uint64_t> reg_handle) -> NTSTATUS
		{
			const auto handle = static_cast<std::uint64_t>(st->objs.allocate_id()) | 0x1000ull;

			if (reg_handle)
				reg_handle.write(handle);

			THREAD_LOG_INFO("EtwRegister(provider=0x{:X}, enable=0x{:X}, context=0x{:X}) -> handle=0x{:X}: "
				"nothing here collects trace events",
				provider_id, enable_callback, callback_context, handle);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "EtwSetInformation",
		[](vcpu&, const std::uint64_t reg_handle, const std::uint32_t info_class,
			const addr_t information, const std::uint32_t length) -> NTSTATUS
		{
			THREAD_LOG_INFO("EtwSetInformation(handle=0x{:X}, class={}, info=0x{:X}, len={}) -> 0",
				reg_handle, info_class, information, length);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "EtwUnregister",
		[](vcpu&, const std::uint64_t reg_handle) -> NTSTATUS
		{
			THREAD_LOG_INFO("EtwUnregister(handle=0x{:X}) -> 0", reg_handle);
			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "WmiQueryTraceInformation",
		[](vcpu&, const std::uint32_t info_class, const addr_t trace_information,
			const std::uint32_t length, emu_object<std::uint32_t> required_length) -> NTSTATUS
		{
			if (required_length)
				required_length.write(0);

			THREAD_LOG_WARN("WmiQueryTraceInformation(class={}, buffer=0x{:X}/{}) -> no trace "
				"session is running", info_class, trace_information, length);

			return STATUS_NOT_SUPPORTED;
		});

	
	state.redirect(mod, "VfQueryDispatchTable",
		[](vcpu&, const addr_t dispatch_table, const std::uint32_t count,
			const addr_t output, const std::uint32_t flags) -> NTSTATUS
		{
			THREAD_LOG_INFO("VfQueryDispatchTable(table=0x{:X}, count={}, out=0x{:X}, flags=0x{:X}) "
				"-> 0", dispatch_table, count, output, flags);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "DifRegisterClassDriverPlugin",
		[](vcpu&, const std::uint64_t a0, const addr_t a1, const std::uint64_t a2,
			const std::uint64_t a3) -> NTSTATUS
		{
			THREAD_LOG_INFO("DifRegisterClassDriverPlugin(0x{:X}, 0x{:X}, 0x{:X}, 0x{:X}) -> 0",
				a0, a1, a2, a3);
			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "FsRtlIsMobileOS", [](vcpu&) -> bool
	{
		THREAD_LOG_INFO("FsRtlIsMobileOS() -> false");
		return false;
	});

	state.redirect(mod, "FsRtlRegisterFileSystemFilterCallbacks",
		[](vcpu&, const addr_t filter_driver_object, const addr_t callbacks) -> NTSTATUS
	{
		THREAD_LOG_INFO("FsRtlRegisterFileSystemFilterCallbacks(driver=0x{:X}, callbacks=0x{:X}) -> 0",
			filter_driver_object, callbacks);
		return STATUS_SUCCESS;
	});

	state.redirect(mod, "FsRtlRegisterFltMgrCalls",
		[](vcpu&, const addr_t flt_registration) -> NTSTATUS
	{
		THREAD_LOG_INFO("FsRtlRegisterFltMgrCalls(registration=0x{:X}) -> 0", flt_registration);
		return STATUS_SUCCESS;
	});

	state.redirect(mod, "FsRtlRegisterMupCalls",
		[](vcpu&, const addr_t registration) -> NTSTATUS
	{
		THREAD_LOG_INFO("FsRtlRegisterMupCalls(registration=0x{:X}) -> 0", registration);
		return STATUS_SUCCESS;
	});

	
	
	const auto expand_caller = std::make_shared<guest_caller>();

	state.redirect(mod, "KeExpandKernelStackAndCalloutEx",
		[expand_caller](vcpu& cpu, const addr_t callout, const addr_t parameter,
			const std::uint64_t size, const bool wait, const addr_t context) -> NTSTATUS
		{
			if (!callout)
				return STATUS_INVALID_PARAMETER;

			if (!wait)
				THREAD_LOG_WARN("KeExpandKernelStackAndCalloutEx: wait=false, but the callout runs "
					"before this returns anyway");

			const std::uint64_t args[] = { parameter };
			expand_caller->call(cpu, callout, args);

			THREAD_LOG_INFO("KeExpandKernelStackAndCalloutEx(callout=0x{:X}, param=0x{:X}, size=0x{:X}, "
				"wait={}, context=0x{:X}) -> callout returned",
				callout, parameter, size, wait, context);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "KeGetRecommendedSharedDataAlignment", [](vcpu&) -> std::uint32_t
	{
		constexpr std::uint32_t alignment = 64;
		THREAD_LOG_INFO("KeGetRecommendedSharedDataAlignment() -> {}", alignment);
		return alignment;
	});

	
	state.redirect(mod, "ExAllocateCacheAwarePushLock",
		[st](vcpu&, const std::uint64_t a0, const std::uint64_t a1) -> addr_t
		{
			const auto addr = st->pool.allocate(0x40, pool_tag("ExCA"), true);

			THREAD_LOG_INFO("ExAllocateCacheAwarePushLock(0x{:X}, 0x{:X}) -> 0x{:X}", a0, a1, addr);
			return addr;
		});

	state.redirect(mod, "ExAllocateTimer",
		[st](vcpu&, const addr_t callback, const addr_t callback_context,
			const std::uint32_t attributes) -> addr_t
		{
			const auto addr = st->pool.allocate(0x40, pool_tag("ExTm"), true);

			THREAD_LOG_INFO("ExAllocateTimer(callback=0x{:X}, context=0x{:X}, attributes=0x{:X}) -> "
				"0x{:X}",
				callback, callback_context, attributes, addr);

			return addr;
		});

	state.redirect(mod, "ExSetTimer",
		[](vcpu&, const addr_t timer, const std::int64_t due_time, const std::uint32_t period,
			const addr_t parameters) -> bool
		{
			THREAD_LOG_INFO("ExSetTimer(0x{:X}, due={}, period={}, parameters=0x{:X})",
				timer, due_time, period, parameters);

			return false;
		});

	
	
	auto init_lookaside = [st, lookaside_stubs](vcpu& cpu, const addr_t lookaside,
		const std::uint32_t type, const std::uint32_t size, const std::uint32_t tag,
		const std::uint32_t maximum_depth, const addr_t allocate, const addr_t free_fn)
	{
		auto& space = *cpu.curr_addr_space();

		if (!allocate || !free_fn)
			ensure_lookaside_default_stubs(cpu, *st, lookaside_stubs);

		_GENERAL_LOOKASIDE_POOL list{};
		list.Depth = 0;
		list.MaximumDepth = static_cast<std::uint16_t>(maximum_depth);
		list.Type = static_cast<_POOL_TYPE>(type);
		list.Tag = tag;
		list.Size = size;
		list.Allocate = guest_ptr<void>(allocate ? allocate : lookaside_stubs->allocate);
		list.Free = guest_ptr<void>(free_fn ? free_fn : lookaside_stubs->free_fn);

		space.write_mem(lookaside, list);
		space.write_mem(lookaside + offsetof(_GENERAL_LOOKASIDE_POOL, ListEntry),
			guest_links(lookaside + offsetof(_GENERAL_LOOKASIDE_POOL, ListEntry),
				lookaside + offsetof(_GENERAL_LOOKASIDE_POOL, ListEntry)));
	};

	state.redirect(mod, "ExInitializeNPagedLookasideList",
		[init_lookaside](vcpu& cpu, const addr_t lookaside, const addr_t allocate,
			const addr_t free_fn, const std::uint32_t flags, const std::uint64_t size,
			const std::uint32_t tag, const std::uint16_t depth)
		{
			init_lookaside(cpu, lookaside, 0, static_cast<std::uint32_t>(size), tag, depth,
				allocate, free_fn);

			THREAD_LOG_INFO("ExInitializeNPagedLookasideList(0x{:X}, size={}, tag='{}', depth={})",
				lookaside, size, pool_tag_name(tag), depth);
		});

	state.redirect(mod, "ExInitializePagedLookasideList",
		[init_lookaside](vcpu& cpu, const addr_t lookaside, const addr_t allocate,
			const addr_t free_fn, const std::uint32_t flags, const std::uint64_t size,
			const std::uint32_t tag, const std::uint16_t depth)
		{
			init_lookaside(cpu, lookaside, 1, static_cast<std::uint32_t>(size), tag, depth,
				allocate, free_fn);

			THREAD_LOG_INFO("ExInitializePagedLookasideList(0x{:X}, size={}, tag='{}', depth={})",
				lookaside, size, pool_tag_name(tag), depth);
		});

	state.redirect(mod, "FsRtlInitExtraCreateParameterLookasideList",
		[init_lookaside](vcpu& cpu, const addr_t lookaside, const std::uint32_t flags,
			const std::uint64_t size, const std::uint32_t tag)
		{
			init_lookaside(cpu, lookaside, (flags & 1) ? 1 : 0, static_cast<std::uint32_t>(size),
				tag, 0x20, 0, 0);

			THREAD_LOG_INFO("FsRtlInitExtraCreateParameterLookasideList(0x{:X}, flags=0x{:X}, "
				"size={}, tag='{}')", lookaside, flags, size, pool_tag_name(tag));
		});

	state.redirect(mod, "MmQuerySystemSize", [](vcpu&) -> std::uint32_t
	{
		constexpr std::uint32_t medium_system = 1;

		THREAD_LOG_INFO("MmQuerySystemSize() -> MmMediumSystem");
		return medium_system;
	});

	state.redirect(mod, "RtlCaptureStackBackTrace",
		[](vcpu&, const std::uint32_t frames_to_skip, const std::uint32_t frames_to_capture,
			const addr_t back_trace, emu_object<std::uint32_t> back_trace_hash) -> std::uint16_t
		{
			if (back_trace_hash)
				back_trace_hash.write(0);

			THREAD_LOG_INFO("RtlCaptureStackBackTrace(skip={}, capture={}, backtrace=0x{:X}) -> 0",
				frames_to_skip, frames_to_capture, back_trace);

			return 0;
		});

	state.redirect(mod, "PsGetVersion",
		[st](vcpu& cpu, emu_object<std::uint32_t> major_version,
			emu_object<std::uint32_t> minor_version, emu_object<std::uint32_t> build_number,
			emu_object<std::uint32_t> platform_id) -> bool
		{
			if (major_version)
				major_version.write(10);

			if (minor_version)
				minor_version.write(0);

			if (build_number)
				build_number.write(st->nt_build_number);

			if (platform_id)
				platform_id.write(2);

			THREAD_LOG_INFO("PsGetVersion() -> 10.0.{}.2", st->nt_build_number);
			return true;
		});

	
	
	state.redirect_ntzw(mod, "SetLdtEntries",
		[](vcpu&, const std::uint64_t, const std::uint64_t, const std::uint64_t,
			const std::uint64_t) -> NTSTATUS
		{
			THREAD_LOG_INFO("NtSetLdtEntries(): no LDT on x64 -> STATUS_NOT_IMPLEMENTED");
			return STATUS_NOT_IMPLEMENTED;
		});

	state.redirect(mod, "EtwRegisterClassicProvider",
		[st](vcpu&, const addr_t provider_id, const std::uint32_t type,
			const addr_t enable_callback, const addr_t callback_context,
			emu_object<std::uint64_t> reg_handle) -> NTSTATUS
		{
			const auto handle = static_cast<std::uint64_t>(st->objs.allocate_id()) | 0x2000ull;

			if (reg_handle)
				reg_handle.write(handle);

			THREAD_LOG_INFO("EtwRegisterClassicProvider(provider=0x{:X}, type={}, enable=0x{:X}, "
				"context=0x{:X}) -> handle=0x{:X}: nothing here collects trace events",
				provider_id, type, enable_callback, callback_context, handle);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoQueryFullDriverPath",
		[st](vcpu& cpu, emu_object<_DRIVER_OBJECT> driver_object,
			emu_object<_UNICODE_STRING> full_path) -> NTSTATUS
		{
			if (!driver_object || !full_path)
				return STATUS_INVALID_PARAMETER;

			auto name = narrow_wstring(win::read_unicode_string(driver_object
				.field(&_DRIVER_OBJECT::DriverName)));

			const std::string prefix = "\\driver\\";

			if (name.size() > prefix.size()
				&& compare_ascii_nocase(std::string_view(name).substr(0, prefix.size()), std::string_view(prefix)) == 0)
			{
				name = name.substr(prefix.size());
			}

			const auto path = "\\SystemRoot\\System32\\drivers\\" + name;
			const auto wide = widen_string(path);
			const auto bytes = wide.size() * sizeof(char16_t);
			const auto buffer = st->pool.allocate(bytes + sizeof(char16_t), pool_tag("IoFP"), true);

			if (!buffer)
				return STATUS_INSUFFICIENT_RESOURCES;

			guest::write_wstring_buffer(*cpu.curr_addr_space(), buffer, wide.size() + 1, wide);

			full_path.write(_UNICODE_STRING{
				.Length = static_cast<unsigned short>(bytes),
				.MaximumLength = static_cast<unsigned short>(bytes + sizeof(char16_t)),
				.Buffer = guest_ptr<char16_t>(buffer),
			});

			THREAD_LOG_INFO("IoQueryFullDriverPath(driver=0x{:X}) -> '{}'",
				driver_object.address(), path);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "MmIsDriverVerifying", [](vcpu&, const addr_t driver_object) -> bool
	{
		THREAD_LOG_INFO("MmIsDriverVerifying(driver=0x{:X}) -> false", driver_object);
		return false;
	});

	state.redirect(mod, "MmIsVerifierEnabled",
		[](vcpu&, emu_object<std::uint32_t> verifier_enabled) -> NTSTATUS
		{
			if (verifier_enabled)
				verifier_enabled.write(0);

			THREAD_LOG_INFO("MmIsVerifierEnabled() -> false");
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlStringFromGUID",
		[st](vcpu& cpu, const addr_t guid, emu_object<_UNICODE_STRING> guid_string) -> NTSTATUS
		{
			if (!guid || !guid_string)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			const auto g = emu_object<_GUID>(space, guid).read();

			const auto text = std::format("{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
				g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
				g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);

			const auto wide = widen_string(text);
			const auto bytes = wide.size() * sizeof(char16_t);
			const auto buffer = st->pool.allocate(bytes + sizeof(char16_t), pool_tag("GUID"), true);

			if (!buffer)
				return STATUS_NO_MEMORY;

			guest::write_wstring_buffer(space, buffer, wide.size() + 1, wide);

			guid_string.write(_UNICODE_STRING{
				.Length = static_cast<unsigned short>(bytes),
				.MaximumLength = static_cast<unsigned short>(bytes + sizeof(char16_t)),
				.Buffer = guest_ptr<char16_t>(buffer),
			});

			THREAD_LOG_INFO("RtlStringFromGUID({}) -> '{}'", text, text);
			return STATUS_SUCCESS;
		});

	
	
	state.redirect(mod, "RtlQueryModuleInformation",
		[](vcpu& cpu, emu_object<std::uint32_t> module_information_array_size,
			const std::uint32_t module_information_size,
			const addr_t module_information) -> NTSTATUS
		{
			constexpr std::uint32_t needed = sizeof(std::uint32_t);

			if (module_information_array_size)
				module_information_array_size.write(needed);

			if (module_information && module_information_size >= needed)
				cpu.curr_addr_space()->write_mem<std::uint32_t>(module_information, 0);

			THREAD_LOG_INFO("RtlQueryModuleInformation(size=0x{:X}, module_size={}, buffer=0x{:X}) "
				"-> no modules listed",
				module_information_array_size.address(), module_information_size,
				module_information);

			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "PsIsHostSilo", [](vcpu&) -> bool
	{
		THREAD_LOG_INFO("PsIsHostSilo() -> true");
		return true;
	});

	state.redirect(mod, "PsCreateSiloContext",
		[st](vcpu&, const addr_t silo, const std::uint64_t size, const std::uint32_t pool_type,
			const addr_t cleanup_callback, emu_object<addr_t> silo_context) -> NTSTATUS
		{
			if (!silo_context)
				return STATUS_INVALID_PARAMETER;

			const auto bytes = std::max<std::size_t>(static_cast<std::size_t>(size), 0x10);
			const auto addr = st->pool.allocate(bytes, pool_tag("Silo"), true);

			if (!addr)
			{
				silo_context.write(0);
				return STATUS_INSUFFICIENT_RESOURCES;
			}

			silo_context.write(addr);

			THREAD_LOG_INFO("PsCreateSiloContext(silo=0x{:X}, size={}, pool_type={}, cleanup=0x{:X}) "
				"-> 0x{:X}", silo, size, pool_type, cleanup_callback, addr);

			return STATUS_SUCCESS;
		});

	
	const auto silo_contexts = std::make_shared<
		std::map<std::pair<addr_t, std::uint32_t>, addr_t>>();

	state.redirect(mod, "PsInsertPermanentSiloContext",
		[st, silo_contexts](vcpu&, const addr_t silo, const std::uint32_t slot,
			const addr_t silo_context) -> NTSTATUS
		{
			(*silo_contexts)[{ silo, slot }] = silo_context;

			THREAD_LOG_INFO("PsInsertPermanentSiloContext(silo=0x{:X}, slot={}, context=0x{:X}) -> 0",
				silo, slot, silo_context);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PsGetPermanentSiloContext",
		[silo_contexts](vcpu&, const addr_t silo, const std::uint32_t slot,
			emu_object<addr_t> silo_context) -> NTSTATUS
		{
			const auto it = silo_contexts->find({ silo, slot });

			if (it == silo_contexts->end())
			{
				if (silo_context)
					silo_context.write(0);

				THREAD_LOG_WARN("PsGetPermanentSiloContext(silo=0x{:X}, slot={}): nothing there",
					silo, slot);
				return STATUS_NOT_FOUND;
			}

			if (silo_context)
				silo_context.write(it->second);

			THREAD_LOG_INFO("PsGetPermanentSiloContext(silo=0x{:X}, slot={}) -> 0x{:X}",
				silo, slot, it->second);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlNtStatusToDosError",
		[](vcpu&, const std::uint32_t status) -> std::uint32_t
		{
			if (status == 0)
				return 0;

			switch (status)
			{
			case 0xC0000034: return 2;   
			case 0xC000000D: return 87;  
			case 0xC0000022: return 5;   
			case 0xC000009A: return 1450; 
			default: return 317;          
			}
		});

	state.redirect(mod, "ExRegisterExtension",
		[st, &mod, &state](vcpu& cpu, const addr_t extension_out, const std::uint32_t version,
			const addr_t registration) -> NTSTATUS
		{
			if (!extension_out || !registration)
				return STATUS_INVALID_PARAMETER;

			if ((version & 0xFFFF0000u) != 0x10000u)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();

			struct ex_extension_registration
			{
				std::uint16_t id;
				std::uint16_t host_version;
				std::uint16_t reserved;
				std::uint16_t functions;
				std::uint64_t table;
				std::uint64_t host_interface;
				std::uint64_t driver;
			} registration_data{};

			space.read_mem(registration, &registration_data, sizeof(registration_data));

			if (!registration_data.table && registration_data.functions)
				return STATUS_INVALID_PARAMETER;

			const auto extension = st->pool.allocate(0x20, pool_tag("Extn"), true);

			if (!extension)
				return STATUS_INSUFFICIENT_RESOURCES;

			const std::uint64_t extension_data[4] = {
				static_cast<std::uint64_t>(registration_data.id)
					| (static_cast<std::uint64_t>(registration_data.host_version) << 16)
					| (static_cast<std::uint64_t>(registration_data.functions) << 32),
				registration_data.table,
				registration_data.host_interface,
				registration_data.driver
			};

			space.write_mem(extension, extension_data, sizeof(extension_data));
			space.write_mem<std::uint64_t>(extension_out, extension);

			if (registration_data.id == 6 && registration_data.host_interface)
			{
				state.redirect(mod, "IoGetIoRateControl",
					[](vcpu&, const addr_t process) -> addr_t
					{
						THREAD_LOG_INFO("IoGetIoRateControl(process=0x{:X}) -> none", process);
						return 0;
					});

				state.redirect(mod, "IoReleaseIoRateControl",
					[](vcpu&, const addr_t control) -> void
					{
						THREAD_LOG_INFO("IoReleaseIoRateControl(control=0x{:X})", control);
					});

				state.redirect(mod, "IoIsProcessAntiMalware",
					[](vcpu&, const addr_t process) -> std::uint8_t
					{
						THREAD_LOG_INFO("IoIsProcessAntiMalware(process=0x{:X}) -> false", process);
						return 0;
					});

				state.redirect(mod, "IoIsIoPriorityBoostActive",
					[](vcpu&, const addr_t thread) -> std::uint8_t
					{
						THREAD_LOG_INFO("IoIsIoPriorityBoostActive(thread=0x{:X}) -> false", thread);
						return 0;
					});

				state.redirect(mod, "IoUpdateThreadIoRateThrottle",
					[](vcpu&) -> std::uint32_t { return 0; });

				state.redirect(mod, "IoUpdateIrpIoAttributionHandle",
					[](vcpu&) -> std::uint32_t { return 0; });

				state.redirect(mod, "IoNotifyQuotaState",
					[](vcpu&) -> std::uint32_t { return 0; });

				state.redirect(mod, "IoIsKernelPagingRead",
					[](vcpu&, const addr_t irp) -> std::uint8_t
					{
						THREAD_LOG_INFO("IoIsKernelPagingRead(irp=0x{:X}) -> false", irp);
						return 0;
					});

				state.redirect(mod, "PspTimerDelayProcess",
					[](vcpu&) -> std::uint32_t { return 0; });

				state.redirect(mod, "PspSetProcessPpmPolicy",
					[](vcpu&) -> std::uint32_t { return 0; });

				state.redirect(mod, "PspTrySetProcessPebThrottlingFlags",
					[](vcpu&) -> std::uint32_t { return 0; });

				state.redirect(mod, "PspSetThreadPpmPolicy",
					[](vcpu&) -> std::uint32_t { return 0; });

				static constexpr const char* interface_names[12] = {
					"IoGetIoRateControl",
					"IoReleaseIoRateControl",
					"IoIsProcessAntiMalware",
					"IoIsIoPriorityBoostActive",
					"IoUpdateThreadIoRateThrottle",
					"IoUpdateIrpIoAttributionHandle",
					"IoNotifyQuotaState",
					"IoIsKernelPagingRead",
					"PspTimerDelayProcess",
					"PspSetProcessPpmPolicy",
					"PspTrySetProcessPebThrottlingFlags",
					"PspSetThreadPpmPolicy",
				};

				const auto interface = st->pool.allocate(0x60, pool_tag("IoRt"), true);

				if (!interface)
					return STATUS_INSUFFICIENT_RESOURCES;

				std::uint64_t interface_data[12] = {};

				for (std::size_t i = 0; i < 12; ++i)
				{
					if (const auto fn = mod.find_symbol(interface_names[i]))
						interface_data[i] = *fn;
					else
						LOG_WARN("{} has no {} symbol, so IopIoRateHostTable slot {} stays empty",
							mod.name, interface_names[i], i);
				}

				space.write_mem(interface, interface_data, sizeof(interface_data));
				space.write_mem<std::uint64_t>(registration_data.host_interface, interface);

				THREAD_LOG_INFO("ExRegisterExtension: IopIoRateHostTable at 0x{:X}, written to 0x{:X}",
					interface, registration_data.host_interface);
			}

			THREAD_LOG_INFO("ExRegisterExtension(version=0x{:X}, id={}, host_version={}, functions={}, "
				"table=0x{:X}, interface=0x{:X}, driver=0x{:X}) -> extension=0x{:X}",
				version, registration_data.id, registration_data.host_version,
				registration_data.functions, registration_data.table,
				registration_data.host_interface, registration_data.driver, extension);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PsRegisterSiloMonitor",
		[](vcpu&, const addr_t monitor, emu_object<addr_t> registered_monitor) -> NTSTATUS
		{
			if (registered_monitor)
				registered_monitor.write(monitor);

			THREAD_LOG_INFO("PsRegisterSiloMonitor(monitor=0x{:X}) -> 0", monitor);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PsStartSiloMonitor", [](vcpu&, const addr_t monitor) -> NTSTATUS
	{
		THREAD_LOG_INFO("PsStartSiloMonitor(monitor=0x{:X}) -> 0", monitor);
		return STATUS_SUCCESS;
	});

	state.redirect(mod, "PsUnregisterSiloMonitor", [](vcpu&, const addr_t monitor) -> NTSTATUS
	{
		THREAD_LOG_INFO("PsUnregisterSiloMonitor(monitor=0x{:X}) -> 0", monitor);
		return STATUS_SUCCESS;
	});

	state.redirect(mod, "PsGetSiloMonitorContextSlot", [](vcpu&, const addr_t monitor) -> std::uint32_t
	{
		THREAD_LOG_INFO("PsGetSiloMonitorContextSlot(monitor=0x{:X}) -> 0", monitor);
		return 0;
	});

	state.redirect(mod, "RtlGetEnabledExtendedFeatures",
		[](vcpu&, const std::uint64_t feature_mask) -> std::uint64_t
		{
			THREAD_LOG_INFO("RtlGetEnabledExtendedFeatures(0x{:X}) -> 0", feature_mask);
			return 0;
		});

	state.redirect(mod, "WheapDefaultErrSrcRecover",
		[](vcpu&, const addr_t error_source, const addr_t context,
			const std::uint32_t type) -> NTSTATUS
		{
			THREAD_LOG_INFO("WheapDefaultErrSrcRecover(0x{:X}, 0x{:X}, {}) -> 0",
				error_source, context, type);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PsAllocSiloContextSlot",
		[](vcpu&, const std::uint32_t flags, emu_object<std::uint32_t> slot) -> NTSTATUS
		{
			if (slot)
				slot.write(0);

			THREAD_LOG_INFO("PsAllocSiloContextSlot(flags=0x{:X}) -> slot 0", flags);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "KeQueryMaximumProcessorCountEx",
		[](vcpu& cpu, const std::uint16_t group_number) -> std::uint32_t
		{
			constexpr std::uint16_t all_processor_groups = 0xFFFF;
			const auto count = (group_number == 0 || group_number == all_processor_groups)
				? static_cast<std::uint32_t>(cpu.emu()->cpus().size()) : 0;

			THREAD_LOG_INFO("KeQueryMaximumProcessorCountEx(group={}) -> {}", group_number, count);
			return count;
		});

	state.redirect(mod, "MmAllocateMappingAddress",
		[st](vcpu&, const std::uint64_t number_of_bytes, const std::uint32_t pool_tag) -> addr_t
		{
			const auto addr = st->pool.allocate(static_cast<std::size_t>(number_of_bytes),
				pool_tag, true);

			THREAD_LOG_INFO("MmAllocateMappingAddress({} bytes, tag='{}') -> 0x{:X}",
				number_of_bytes, pool_tag_name(pool_tag), addr);

			return addr;
		});

	state.redirect(mod, "MmFreeMappingAddress",
		[st](vcpu&, const addr_t base_address, const std::uint32_t pool_tag)
		{
			if (!base_address)
				return;

			const auto freed = st->pool.free(base_address);

			THREAD_LOG_INFO("MmFreeMappingAddress(0x{:X}, tag='{}') -> {}",
				base_address, pool_tag_name(pool_tag), static_cast<bool>(freed));
		});

	state.redirect(mod, "MmSizeOfMdl",
		[](vcpu&, [[maybe_unused]] const addr_t base_address,
			const std::uint64_t length) -> std::uint64_t
		{
			constexpr std::uint64_t page_size = 0x1000;
			const auto pages = (length + page_size - 1) / page_size;
			const auto size = sizeof(_MDL) + pages * sizeof(std::uint64_t);

			THREAD_LOG_INFO("MmSizeOfMdl(len=0x{:X}) -> {}", length, size);
			return size;
		});

	state.redirect(mod, "RtlLengthRequiredSid",
		[](vcpu&, const std::uint32_t sub_authority_count) -> std::uint32_t
		{
			const auto size = 8u + 4u * sub_authority_count;

			THREAD_LOG_INFO("RtlLengthRequiredSid({}) -> {}", sub_authority_count, size);
			return size;
		});

	state.redirect(mod, "KseRegisterShim",
		[](vcpu&, const addr_t shim, const addr_t context) -> NTSTATUS
		{
			THREAD_LOG_INFO("KseRegisterShim(0x{:X}, 0x{:X}) -> 0: no shim is ever called",
				shim, context);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "DbgSetDebugFilterState",
		[](vcpu&, const std::uint32_t component_id, const std::uint32_t level,
			const bool state) -> NTSTATUS
		{
			THREAD_LOG_INFO("DbgSetDebugFilterState(component={}, level={}, state={})",
				component_id, level, state);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoWMIRegistrationControl",
		[](vcpu&, const addr_t device_object, const std::uint32_t action) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoWMIRegistrationControl(device=0x{:X}, action=0x{:X}) -> 0: no wmi "
				"irp is ever sent", device_object, action);
			return STATUS_SUCCESS;
		});

	
	const auto generic_mapping = std::make_shared<addr_t>(0);

	state.redirect(mod, "IoGetFileObjectGenericMapping",
		[st, generic_mapping](vcpu& cpu) -> addr_t
		{
			if (!*generic_mapping)
			{
				auto& space = *cpu.curr_addr_space();
				const auto addr = st->pool.allocate(0x10, pool_tag("GenM"), true);

				if (!addr)
					return 0;

				const std::uint32_t mapping[] = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };
				space.write_mem(addr, mapping, sizeof(mapping));
				*generic_mapping = addr;
			}

			THREAD_LOG_INFO("IoGetFileObjectGenericMapping() -> 0x{:X}", *generic_mapping);
			return *generic_mapping;
		});

	state.redirect(mod, "RtlMapGenericMask",
		[](vcpu& cpu, emu_object<std::uint32_t> access_mask, const addr_t mapping)
		{
			if (!access_mask || !mapping)
				return;

			auto& space = *cpu.curr_addr_space();
			auto mask = access_mask.read();
			const auto generic_read = 0x80000000u;
			const auto generic_write = 0x40000000u;
			const auto generic_execute = 0x20000000u;
			const auto generic_all = 0x10000000u;
			const auto generic_bits = generic_read | generic_write | generic_execute | generic_all;

			std::uint32_t mapped[4]{};
			space.read_mem(mapping, mapped, sizeof(mapped));

			auto out = mask & ~generic_bits;

			if (mask & generic_read)
				out |= mapped[0];

			if (mask & generic_write)
				out |= mapped[1];

			if (mask & generic_execute)
				out |= mapped[2];

			if (mask & generic_all)
				out |= mapped[3];

			access_mask.write(out);

			THREAD_LOG_INFO("RtlMapGenericMask(0x{:X} -> 0x{:X})", mask, out);
		});

	
	state.redirect(mod, "ObGetObjectSecurity",
		[st](vcpu&, const addr_t object, emu_object<addr_t> security_descriptor,
			emu_object<std::uint8_t> memory_allocated) -> NTSTATUS
		{
			if (!security_descriptor || !memory_allocated)
				return STATUS_INVALID_PARAMETER;

			const auto addr = st->pool.allocate(0x40, pool_tag("SecD"), true);

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			security_descriptor.write(addr);
			memory_allocated.write(1);

			THREAD_LOG_INFO("ObGetObjectSecurity(object=0x{:X}) -> empty descriptor 0x{:X}",
				object, addr);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "ObReleaseObjectSecurity",
		[st](vcpu&, const addr_t security_descriptor, const bool memory_allocated)
		{
			if (security_descriptor && memory_allocated)
				st->pool.free(security_descriptor);

			THREAD_LOG_INFO("ObReleaseObjectSecurity(0x{:X}, allocated={})",
				security_descriptor, memory_allocated);
		});

	state.redirect(mod, "RtlGetDaclSecurityDescriptor",
		[](vcpu& cpu, const addr_t security_descriptor, emu_object<std::uint8_t> dacl_present,
			emu_object<addr_t> dacl, emu_object<std::uint8_t> dacl_defaulted) -> NTSTATUS
		{
			if (!security_descriptor)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			const auto control = space.read_mem<std::uint16_t>(security_descriptor + 2);
			constexpr std::uint16_t se_dacl_present = 0x0004;
			constexpr std::uint16_t se_dacl_defaulted = 0x0008;

			const bool present = (control & se_dacl_present) != 0;
			const auto offset = space.read_mem<std::uint32_t>(security_descriptor + 16);

			if (dacl_present)
				dacl_present.write(present ? 1 : 0);

			if (dacl)
				dacl.write(present && offset ? security_descriptor + offset : 0);

			if (dacl_defaulted)
				dacl_defaulted.write((control & se_dacl_defaulted) ? 1 : 0);

			THREAD_LOG_INFO("RtlGetDaclSecurityDescriptor(0x{:X}) -> present={}",
				security_descriptor, present);

			return STATUS_SUCCESS;
		});

	
	const auto host_silo = std::make_shared<addr_t>(0);

	state.redirect(mod, "PsGetCurrentServerSilo",
		[st, host_silo](vcpu&) -> addr_t
		{
			if (!*host_silo)
			{
				const auto addr = st->pool.allocate(0x400, pool_tag("Silo"), true);

				if (!addr)
					return 0;

				*host_silo = addr;
			}

			return *host_silo;
		});

	state.redirect(mod, "PsIsCurrentThreadInServerSilo", [](vcpu&) -> bool
	{
		return false;
	});

	
	const auto global_slots = std::make_shared<std::unordered_map<std::uint32_t, std::array<std::uint8_t, 64>>>();

	state.redirect(mod, "RtlGetSystemGlobalData",
		[st, global_slots](vcpu& cpu, const std::uint32_t index, const addr_t buffer,
			const std::uint64_t size) -> NTSTATUS
		{
			if (size > 64)
				return STATUS_INVALID_PARAMETER;

			auto& storage = (*global_slots)[index];
			cpu.curr_addr_space()->write_mem(buffer, storage.data(), static_cast<std::size_t>(size));

			THREAD_LOG_INFO("RtlGetSystemGlobalData(index={}, buffer=0x{:X}, size={})",
				index, buffer, size);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlSetSystemGlobalData",
		[st, global_slots](vcpu& cpu, const std::uint32_t index, const addr_t buffer,
			const std::uint64_t size) -> NTSTATUS
		{
			if (size > 64)
				return STATUS_INVALID_PARAMETER;

			auto& storage = (*global_slots)[index];
			cpu.curr_addr_space()->read_mem(buffer, storage.data(), static_cast<std::size_t>(size));

			THREAD_LOG_INFO("RtlSetSystemGlobalData(index={}, buffer=0x{:X}, size={})",
				index, buffer, size);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlGetPersistedStateLocation",
		[](vcpu& cpu, const addr_t source_id, const addr_t custom_value,
			const addr_t default_path, const std::uint32_t location_type,
			const addr_t target_path, const std::uint32_t buffer_length,
			emu_object<std::uint32_t> buffer_length_out) -> NTSTATUS
		{
			auto& space = *cpu.curr_addr_space();
			const auto source = source_id ? guest::read_wstring(space, source_id)
				: std::u16string{};
			const auto custom = custom_value ? guest::read_wstring(space, custom_value)
				: std::u16string{};
			const auto fallback = default_path ? guest::read_wstring(space, default_path)
				: std::u16string{};
			const auto path = !fallback.empty() ? fallback : custom;
			const auto needed = static_cast<std::uint32_t>((path.size() + 1) * sizeof(char16_t));

			if (buffer_length_out)
				buffer_length_out.write(needed);

			if (!target_path || buffer_length < needed)
				return STATUS_BUFFER_TOO_SMALL;

			guest::write_wstring_buffer(space, target_path, buffer_length / sizeof(char16_t), path);

			THREAD_LOG_INFO("RtlGetPersistedStateLocation('{}', type={}) -> '{}'",
				narrow_wstring(source), location_type, narrow_wstring(path));

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "VslExchangeEntropy",
		[](vcpu&, const addr_t context, const addr_t input, const std::uint64_t input_size,
			const addr_t output, const std::uint64_t output_size) -> NTSTATUS
		{
			THREAD_LOG_INFO("VslExchangeEntropy(...): no vsm here, nothing exchanged");
			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "wcsncpy_s",
		[](vcpu& cpu, const addr_t destination, const std::uint64_t destination_size,
			const addr_t source, const std::uint64_t count) -> std::int32_t
		{
			if (!destination || !destination_size || !source)
				return 22;

			auto& space = *cpu.curr_addr_space();
			const auto text = guest::read_wstring(space, source);
			const auto limit = static_cast<std::size_t>(destination_size) - 1;
			const auto copy = count == static_cast<std::uint64_t>(-1)
				? text.size() : std::min<std::size_t>(text.size(), static_cast<std::size_t>(count));
			const auto take = std::min(copy, limit);

			space.write_mem(destination, text.data(), take * sizeof(char16_t));
			space.write_mem<char16_t>(destination + take * sizeof(char16_t), u'\0');

			return 0;
		});

	state.redirect_ntzw(mod, "SetSystemInformation",
		[](vcpu&, const std::uint32_t info_class, const addr_t information,
			const std::uint32_t length) -> NTSTATUS
		{
			THREAD_LOG_INFO("NtSetSystemInformation(class={}, info=0x{:X}/{}) -> 0",
				info_class, information, length);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "KeGetProcessorNumberFromIndex",
		[](vcpu& cpu, const std::uint32_t index, emu_object<void> processor_number) -> NTSTATUS
		{
			if (!processor_number || index >= cpu.emu()->cpus().size())
				return STATUS_INVALID_PARAMETER;

			std::uint8_t out[4] = { 0, static_cast<std::uint8_t>(index), 0, 0 };
			cpu.curr_addr_space()->write_mem(processor_number.address(), out, sizeof(out));

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "KeQueryLogicalProcessorRelationship",
		[](vcpu&, const addr_t processor_number, const std::uint32_t relationship,
			const addr_t information, const addr_t length) -> NTSTATUS
		{
			THREAD_LOG_INFO("KeQueryLogicalProcessorRelationship(type={}, info=0x{:X}, len=0x{:X}) "
				"-> no topology",
				relationship, information, length);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "MmAllocateNodePagesForMdlEx",
		[st](vcpu& cpu, [[maybe_unused]] const std::uint64_t low_address,
			[[maybe_unused]] const std::uint64_t high_address, const std::uint64_t total_bytes,
			[[maybe_unused]] const std::uint64_t skip_bytes, const std::uint32_t alignment,
			const std::uint32_t node, const std::uint32_t flags) -> addr_t
		{
			constexpr std::uint64_t page_size = 0x1000;
			const auto pages = (total_bytes + page_size - 1) / page_size;
			const auto size = sizeof(_MDL) + pages * sizeof(std::uint64_t);
			const auto addr = st->pool.allocate(static_cast<std::size_t>(size), pool_tag("Mdl "), true);

			if (addr)
			{
				_MDL mdl{};
				mdl.ByteCount = static_cast<std::uint32_t>(total_bytes);
				emu_object<_MDL>(*cpu.curr_addr_space(), addr).write(mdl);
			}

			THREAD_LOG_INFO("MmAllocateNodePagesForMdlEx({} bytes, node={}, flags=0x{:X}) -> 0x{:X}",
				total_bytes, node, flags, addr);

			return addr;
		});

	state.redirect(mod, "RtlInitializeSid",
		[](vcpu& cpu, const addr_t sid, const addr_t authority,
			const std::uint8_t sub_authority_count) -> NTSTATUS
		{
			if (!sid)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			std::uint8_t header[8] = {};
			header[0] = 1;
			header[1] = sub_authority_count;

			if (authority)
				space.read_mem(authority, header + 2, 6);

			space.write_mem(sid, header, sizeof(header));

			for (std::uint32_t i = 0; i < sub_authority_count; ++i)
				space.write_mem<std::uint32_t>(sid + 8 + i * 4, 0);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlLengthSecurityDescriptor",
		[](vcpu& cpu, const addr_t security_descriptor) -> std::uint32_t
		{
			if (!security_descriptor)
				return 0;

			auto& space = *cpu.curr_addr_space();
			const auto control = space.read_mem<std::uint16_t>(security_descriptor + 2);

			if (!(control & 0x8000))
				return 0x40;

			std::size_t end = 0x14;

			for (const std::uint32_t at : { 4u, 8u })
			{
				const auto offset = space.read_mem<std::uint32_t>(security_descriptor + at);

				if (offset)
				{
					const auto count = space.read_mem<std::uint8_t>(security_descriptor + offset + 1);
					end = std::max<std::size_t>(end, offset + 8 + 4 * count);
				}
			}

			for (const std::uint32_t at : { 12u, 16u })
			{
				const auto offset = space.read_mem<std::uint32_t>(security_descriptor + at);

				if (offset)
				{
					const auto acl_size = space.read_mem<std::uint16_t>(security_descriptor + offset + 2);
					end = std::max<std::size_t>(end, offset + acl_size);
				}
			}

			return static_cast<std::uint32_t>(end);
		});

	
	
	state.redirect(mod, "_alloca_probe", [](vcpu& cpu) -> std::uint64_t
	{
		return cpu.emu()->call_conv()->read_ret(cpu);
	});

	
	
	const auto reinit_caller = std::make_shared<guest_caller>();

	state.redirect(mod, "IoRegisterDriverReinitialization",
		[reinit_caller](vcpu& cpu, const addr_t driver_object, const addr_t routine,
			const addr_t context)
		{
			if (!routine)
				return;

			const std::uint64_t args[] = { driver_object, context };
			reinit_caller->call(cpu, routine, args);

			THREAD_LOG_INFO("IoRegisterDriverReinitialization(driver=0x{:X}, routine=0x{:X}, "
				"context=0x{:X}): routine called before returning",
				driver_object, routine, context);
		});

	state.redirect(mod, "IoRegisterBootDriverReinitialization",
		[reinit_caller](vcpu& cpu, const addr_t driver_object, const addr_t routine,
			const addr_t context)
		{
			if (!routine)
				return;

			const std::uint64_t args[] = { driver_object, context };
			reinit_caller->call(cpu, routine, args);

			THREAD_LOG_INFO("IoRegisterBootDriverReinitialization(driver=0x{:X}, routine=0x{:X}, "
				"context=0x{:X}): routine called before returning",
				driver_object, routine, context);
		});

	

	
	
	const auto read_slist = [](vcpu& cpu, const addr_t head, std::uint64_t& depth,
		std::uint64_t& sequence, addr_t& next)
	{
		auto& space = *cpu.curr_addr_space();
		const auto low = space.read_mem<std::uint64_t>(head);
		const auto high = space.read_mem<std::uint64_t>(head + 8);
		depth = low & 0xFFFF;
		sequence = (low >> 16) & 0xFFFFFFFFFFFFULL;
		next = high & ~0xFULL;
	};

	const auto write_slist = [](vcpu& cpu, const addr_t head, const std::uint64_t depth,
		const std::uint64_t sequence, const addr_t next)
	{
		auto& space = *cpu.curr_addr_space();
		space.write_mem<std::uint64_t>(head, (depth & 0xFFFF) | ((sequence & 0xFFFFFFFFFFFFULL) << 16));
		space.write_mem<std::uint64_t>(head + 8, next & ~0xFULL);
	};

	state.redirect(mod, "FirstEntrySList",
		[read_slist](vcpu& cpu, const addr_t head) -> addr_t
		{
			if (!head)
				return 0;

			std::uint64_t depth = 0, seq = 0;
			addr_t next = 0;
			read_slist(cpu, head, depth, seq, next);

			THREAD_LOG_INFO("FirstEntrySList(0x{:X}) -> 0x{:X}", head, next);
			return next;
		});

	state.redirect(mod, "RtlpInterlockedPushEntrySList",
		[read_slist, write_slist](vcpu& cpu, const addr_t head, const addr_t entry) -> addr_t
		{
			if (!head || !entry)
				return 0;

			std::uint64_t depth = 0, seq = 0;
			addr_t next = 0;
			read_slist(cpu, head, depth, seq, next);
			cpu.curr_addr_space()->write_mem<std::uint64_t>(entry, next);
			write_slist(cpu, head, depth + 1, (seq + 1) & 0xFFFFFFFFFFFFULL, entry);

			THREAD_LOG_INFO("RtlpInterlockedPushEntrySList(0x{:X}, entry=0x{:X}) -> 0x{:X}",
				head, entry, next);
			return next;
		});

	state.redirect(mod, "ExpInterlockedFlushSList",
		[read_slist, write_slist](vcpu& cpu, const addr_t head) -> addr_t
		{
			if (!head)
				return 0;

			std::uint64_t depth = 0, seq = 0;
			addr_t next = 0;
			read_slist(cpu, head, depth, seq, next);
			write_slist(cpu, head, 0, (seq + 1) & 0xFFFFFFFFFFFFULL, 0);

			THREAD_LOG_INFO("ExpInterlockedFlushSList(0x{:X}) -> 0x{:X}", head, next);
			return next;
		});

	state.redirect(mod, "RtlInterlockedPopEntrySList",
		[read_slist, write_slist](vcpu& cpu, const addr_t head) -> addr_t
		{
			if (!head)
				return 0;

			std::uint64_t depth = 0, seq = 0;
			addr_t next = 0;
			read_slist(cpu, head, depth, seq, next);

			if (!next)
			{
				THREAD_LOG_INFO("RtlInterlockedPopEntrySList(0x{:X}) -> empty", head);
				return 0;
			}

			const auto entry_next = cpu.curr_addr_space()->read_mem<std::uint64_t>(next) & ~0xFULL;
			write_slist(cpu, head, depth ? depth - 1 : 0, (seq + 1) & 0xFFFFFFFFFFFFULL,
				static_cast<addr_t>(entry_next));

			THREAD_LOG_INFO("RtlInterlockedPopEntrySList(0x{:X}) -> 0x{:X}", head, next);
			return next;
		});

	state.redirect(mod, "RtlRunOnceInitialize",
		[](vcpu& cpu, const addr_t run_once)
		{
			if (!run_once)
				return;

			cpu.curr_addr_space()->write_mem<std::uint64_t>(run_once, 0);
			THREAD_LOG_INFO("RtlRunOnceInitialize(0x{:X})", run_once);
		});

	state.redirect(mod, "RtlRunOnceExecuteOnce",
		[st](vcpu& cpu, const addr_t run_once, const addr_t init_fn, const addr_t parameter,
			const addr_t context) -> NTSTATUS
		{
			auto& space = *cpu.curr_addr_space();

			if (!run_once || !init_fn)
				return STATUS_INVALID_PARAMETER;

			if (space.read_mem<std::uint64_t>(run_once) != 0)
			{
				THREAD_LOG_INFO("RtlRunOnceExecuteOnce(0x{:X}): already initialized", run_once);
				return STATUS_SUCCESS;
			}

			const auto ctx_ptr = context ? context : guest_caller::scratch_base(cpu, 0x20);

			if (!context)
				space.write_mem<std::uint64_t>(ctx_ptr, 0);

			const std::uint64_t args[] = { run_once, parameter, ctx_ptr };
			const auto result = static_cast<std::uint8_t>(st->calls.call(cpu, init_fn, args) & 0xFF);

			if (result)
				space.write_mem<std::uint64_t>(run_once, init_fn);

			THREAD_LOG_INFO("RtlRunOnceExecuteOnce(0x{:X}, init=0x{:X}, param=0x{:X}) "
				"-> init returned {}", run_once, init_fn, parameter, result);

			return result ? STATUS_SUCCESS : static_cast<NTSTATUS>(0xC0000001);
		});

	state.redirect(mod, "RtlGetCallersAddress",
		[](vcpu& cpu, emu_object<addr_t> callers_address, emu_object<addr_t> callers_caller)
		{
			auto& space = *cpu.curr_addr_space();
			addr_t first = 0;

			try
			{
				first = space.read_mem<addr_t>(cpu.sp());
			}
			catch (...)
			{
				first = 0;
			}

			if (callers_address)
				callers_address.write(first);

			if (callers_caller)
				callers_caller.write(first);

			THREAD_LOG_INFO("RtlGetCallersAddress() -> caller=0x{:X}", first);
		});

	state.redirect(mod, "KeSetTargetProcessorDpcEx",
		[](vcpu& cpu, const addr_t dpc, const addr_t processor_number) -> NTSTATUS
		{
			auto& space = *cpu.curr_addr_space();
			const auto number = processor_number ? space.read_mem<std::uint8_t>(processor_number + 2) : 0;

			if (dpc)
				space.write_mem<std::uint16_t>(dpc + 2, number);

			THREAD_LOG_INFO("KeSetTargetProcessorDpcEx(dpc=0x{:X}, cpu={}) -> 0", dpc, number);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "KeSetImportanceDpc",
		[](vcpu& cpu, const addr_t dpc, const std::uint32_t importance)
		{
			if (dpc)
				cpu.curr_addr_space()->write_mem<std::uint8_t>(dpc + 1,
					static_cast<std::uint8_t>(importance));

			THREAD_LOG_INFO("KeSetImportanceDpc(dpc=0x{:X}, importance={})", dpc, importance);
		});

	state.redirect(mod, "KeIsExecutingDpc", [](vcpu&) -> bool
	{
		return false;
	});

	state.redirect(mod, "KeAcquireInStackQueuedSpinLockAtDpcLevel",
		[](vcpu& cpu, const addr_t spin_lock, const addr_t lock_handle)
		{
			auto& space = *cpu.curr_addr_space();

			if (lock_handle)
			{
				space.write_mem<std::uint64_t>(lock_handle, spin_lock);
				space.write_mem<std::uint64_t>(lock_handle + 8, 0);
			}

			THREAD_LOG_INFO("KeAcquireInStackQueuedSpinLockAtDpcLevel(lock=0x{:X}, handle=0x{:X})",
				spin_lock, lock_handle);
		});

	state.redirect(mod, "KeReleaseInStackQueuedSpinLockFromDpcLevel",
		[](vcpu&, const addr_t lock_handle)
		{
			THREAD_LOG_INFO("KeReleaseInStackQueuedSpinLockFromDpcLevel(handle=0x{:X})", lock_handle);
		});

	state.redirect(mod, "KxReleaseQueuedSpinLock",
		[](vcpu&, const addr_t lock)
		{
			THREAD_LOG_INFO("KxReleaseQueuedSpinLock(lock=0x{:X})", lock);
		});

	state.redirect(mod, "KeTestSpinLock",
		[](vcpu&, const addr_t spin_lock) -> bool
		{
			THREAD_LOG_INFO("KeTestSpinLock(lock=0x{:X}) -> false", spin_lock);
			return false;
		});

	state.redirect(mod, "KeAcquireInStackQueuedSpinLock",
		[](vcpu& cpu, const addr_t spin_lock, const addr_t lock_handle)
		{
			auto& space = *cpu.curr_addr_space();

			if (lock_handle)
			{
				
				space.write_mem<std::uint64_t>(lock_handle, spin_lock);
				space.write_mem<std::uint64_t>(lock_handle + 8, 0);
				space.write_mem<std::uint8_t>(lock_handle + 16, 0);
			}

			THREAD_LOG_INFO("KeAcquireInStackQueuedSpinLock(lock=0x{:X}, handle=0x{:X})",
				spin_lock, lock_handle);
		});

	state.redirect(mod, "KeReleaseInStackQueuedSpinLock",
		[](vcpu&, const addr_t lock_handle)
		{
			THREAD_LOG_INFO("KeReleaseInStackQueuedSpinLock(handle=0x{:X})", lock_handle);
		});

	state.redirect(mod, "KeGetProcessorIndexFromNumber",
		[](vcpu& cpu, const addr_t processor_number) -> std::uint32_t
		{
			const auto number = processor_number
				? cpu.curr_addr_space()->read_mem<std::uint8_t>(processor_number + 2) : 0;

			THREAD_LOG_INFO("KeGetProcessorIndexFromNumber(cpu={}) -> {}", number, number);
			return number;
		});

	state.redirect(mod, "KeSetPriorityThread",
		[](vcpu&, emu_object<_KTHREAD> thread, const std::int32_t priority) -> std::int32_t
		{
			if (!thread)
				return 0;

			const auto previous = thread.field(&_KTHREAD::Priority).read();
			const auto updated = static_cast<char>(priority);
			thread.field(&_KTHREAD::BasePriority).write(updated);
			thread.field(&_KTHREAD::Priority).write(updated);

			THREAD_LOG_INFO("KeSetPriorityThread(thread=0x{:X}, priority={}) -> {}",
				thread.address(), priority, previous);
			return previous;
		});

	state.redirect(mod, "KeSetSystemGroupAffinityThread",
		[](vcpu& cpu, const addr_t affinity, const addr_t previous_affinity)
		{
			auto& space = *cpu.curr_addr_space();

			if (previous_affinity)
			{
				_GROUP_AFFINITY previous{};
				previous.Mask = affinity_mask(cpu.emu()->cpus().size());
				previous.Group = 0;
				space.write_mem(previous_affinity, &previous, sizeof(previous));
			}

			THREAD_LOG_INFO("KeSetSystemGroupAffinityThread(affinity=0x{:X}, previous=0x{:X})",
				affinity, previous_affinity);
		});

	state.redirect(mod, "KeRevertToUserGroupAffinityThread",
		[](vcpu&, const addr_t previous_affinity)
		{
			THREAD_LOG_INFO("KeRevertToUserGroupAffinityThread(previous=0x{:X})", previous_affinity);
		});

	state.redirect(mod, "IoGetStackLimits",
		[](vcpu& cpu, emu_object<addr_t> low_limit, emu_object<addr_t> high_limit)
		{
			const auto sp = cpu.sp();
			const auto low = (sp - 0x8000) & ~addr_t(0xFFF);
			const auto high = (sp + 0x1000) & ~addr_t(0xFFF);

			if (low_limit)
				low_limit.write(low);

			if (high_limit)
				high_limit.write(high);

			THREAD_LOG_INFO("IoGetStackLimits() -> 0x{:X}..0x{:X}", low, high);
		});

	state.redirect(mod, "MmIsDriverVerifyingByAddress", [](vcpu&, const addr_t address) -> bool
	{
		THREAD_LOG_INFO("MmIsDriverVerifyingByAddress(0x{:X}) -> false", address);
		return false;
	});

	state.redirect(mod, "CmRegisterMachineHiveLoadedNotification",
		[](vcpu&, const addr_t callback, const addr_t context, const std::uint32_t flags) -> NTSTATUS
		{
			THREAD_LOG_INFO("CmRegisterMachineHiveLoadedNotification(callback=0x{:X}, context=0x{:X}, "
				"flags=0x{:X}) -> 0", callback, context, flags);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlCreateHashTable",
		[st](vcpu& cpu, const addr_t hash_table_out, const std::uint32_t shift,
			const std::uint32_t flags) -> bool
		{
			if (!hash_table_out)
				return false;

			const auto addr = st->pool.allocate(0x40, pool_tag("RtlH"), true);

			if (!addr)
				return false;

			cpu.curr_addr_space()->write_mem<std::uint64_t>(hash_table_out, addr);
			THREAD_LOG_INFO("RtlCreateHashTable(shift={}, flags=0x{:X}) -> 0x{:X}", shift, flags, addr);
			return true;
		});

	state.redirect(mod, "RtlCreateHashTableEx",
		[st](vcpu& cpu, const addr_t hash_table_out, const std::uint32_t shift,
			const std::uint32_t flags) -> bool
		{
			if (!hash_table_out)
				return false;

			const auto addr = st->pool.allocate(0x40, pool_tag("RtlH"), true);

			if (!addr)
				return false;

			cpu.curr_addr_space()->write_mem<std::uint64_t>(hash_table_out, addr);
			THREAD_LOG_INFO("RtlCreateHashTableEx(shift={}, flags=0x{:X}) -> 0x{:X}", shift, flags, addr);
			return true;
		});

	state.redirect(mod, "RtlClearAllBits",
		[](vcpu& cpu, const addr_t bitmap)
		{
			if (!bitmap)
				return;

			auto& space = *cpu.curr_addr_space();
			const auto size = space.read_mem<std::uint32_t>(bitmap);
			const auto buffer = space.read_mem<std::uint64_t>(bitmap + 8);

			if (buffer)
			{
				const auto bytes = ((static_cast<std::size_t>(size) + 31) / 32) * 4;
				std::vector<std::uint8_t> zeros(bytes);
				space.write_mem(buffer, zeros.data(), zeros.size());
			}

			THREAD_LOG_INFO("RtlClearAllBits(0x{:X}, {} bits)", bitmap, size);
		});

	state.redirect(mod, "RtlSetBit",
		[](vcpu& cpu, const addr_t bitmap, const std::uint32_t bit)
		{
			if (!bitmap)
				return;

			auto& space = *cpu.curr_addr_space();
			const auto size = space.read_mem<std::uint32_t>(bitmap);
			const auto buffer = space.read_mem<std::uint64_t>(bitmap + 8);

			if (buffer && bit < size)
			{
				const auto at = buffer + (bit / 32) * 4;
				auto word = space.read_mem<std::uint32_t>(at);
				word |= (1u << (bit % 32));
				space.write_mem<std::uint32_t>(at, word);
			}

			THREAD_LOG_INFO("RtlSetBit(0x{:X}, {})", bitmap, bit);
		});

	state.redirect(mod, "RtlTestBit",
		[](vcpu& cpu, const addr_t bitmap, const std::uint32_t bit) -> bool
		{
			if (!bitmap)
				return false;

			auto& space = *cpu.curr_addr_space();
			const auto size = space.read_mem<std::uint32_t>(bitmap);
			const auto buffer = space.read_mem<std::uint64_t>(bitmap + 8);

			if (!buffer || bit >= size)
				return false;

			const auto at = buffer + (bit / 32) * 4;
			const auto word = space.read_mem<std::uint32_t>(at);
			const bool set = (word & (1u << (bit % 32))) != 0;
			THREAD_LOG_INFO("RtlTestBit(0x{:X}, {}) -> {}", bitmap, bit, set);
			return set;
		});

	state.redirect(mod, "RtlCopySid",
		[](vcpu& cpu, const std::uint32_t destination_length, const addr_t destination,
			const addr_t source) -> bool
		{
			if (!destination || !source)
				return false;

			try
			{
				auto& space = *cpu.curr_addr_space();
				const auto count = space.read_mem<std::uint8_t>(source + 1);
				const auto length = 8 + count * 4;

				if (length > destination_length)
					return false;

				std::vector<std::uint8_t> bytes(length);
				space.read_mem(source, bytes.data(), length);
				space.write_mem(destination, bytes.data(), length);
			}
			catch (...)
			{
				return false;
			}

			THREAD_LOG_INFO("RtlCopySid(dest=0x{:X}, src=0x{:X}) -> true", destination, source);
			return true;
		});

	state.redirect(mod, "RtlValidSid",
		[](vcpu& cpu, const addr_t sid) -> bool
		{
			if (!sid)
				return false;

			try
			{
				auto& space = *cpu.curr_addr_space();
				const auto revision = space.read_mem<std::uint8_t>(sid);
				const auto count = space.read_mem<std::uint8_t>(sid + 1);

				if (revision != 1 || count > 15)
					return false;

				if (count)
					(void)space.read_mem<std::uint8_t>(sid + 8 + count * 4 - 1);
			}
			catch (...)
			{
				return false;
			}

			THREAD_LOG_INFO("RtlValidSid(0x{:X}) -> true", sid);
			return true;
		});

	state.redirect(mod, "RtlValidSecurityDescriptor",
		[](vcpu& cpu, const addr_t descriptor) -> bool
		{
			const bool valid = descriptor
				&& cpu.curr_addr_space()->read_mem<std::uint8_t>(descriptor) == security_descriptor_revision;

			THREAD_LOG_INFO("RtlValidSecurityDescriptor(0x{:X}) -> {}", descriptor, valid);
			return valid;
		});

	state.redirect(mod, "SeSetSecurityDescriptorInfo",
		[](vcpu&, const addr_t object, const addr_t security_information,
			const addr_t modification_descriptor, const addr_t objects_security_descriptor,
			const std::uint32_t pool_type, const std::uint32_t pool_tag) -> NTSTATUS
		{
			THREAD_LOG_INFO("SeSetSecurityDescriptorInfo(object=0x{:X}, info=0x{:X}, modification=0x{:X}, "
				"descriptor=0x{:X}, pool_type=0x{:X}, tag='{}'): the descriptor is left as it is -> 0",
				object, security_information, modification_descriptor, objects_security_descriptor,
				pool_type, pool_tag_name(pool_tag));
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "ExInitializeLookasideListEx",
		[init_lookaside](vcpu& cpu, const addr_t lookaside, const addr_t allocate,
			const addr_t free_fn, const std::uint32_t pool_type, const std::uint32_t flags,
			const std::uint64_t size, const std::uint32_t tag, const std::uint32_t depth) -> NTSTATUS
		{
			const auto item_size = size && size <= 0x1000000 ? static_cast<std::uint32_t>(size) : 0;
			init_lookaside(cpu, lookaside, (pool_type & 1) ? 1 : 0, item_size, tag,
				depth <= 0xFFFF ? depth : 0, allocate, free_fn);

			THREAD_LOG_INFO("ExInitializeLookasideListEx(0x{:X}, pool_type=0x{:X}, flags=0x{:X}, "
				"size={}, tag='{}', depth={}) -> 0",
				lookaside, pool_type, flags, item_size, pool_tag_name(tag), depth);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "KeRegisterProcessorChangeCallback",
		[st](vcpu&, const addr_t callback, const addr_t context,
			const std::uint32_t flags) -> addr_t
		{
			const auto handle = st->pool.allocate(0x10, pool_tag("KpR?"), true);

			THREAD_LOG_INFO("KeRegisterProcessorChangeCallback(callback=0x{:X}, context=0x{:X}, "
				"flags=0x{:X}) -> 0x{:X}", callback, context, flags, handle);

			return handle;
		});

	state.redirect(mod, "PcwRegister",
		[st](vcpu& cpu, const addr_t registration_out, const addr_t info) -> NTSTATUS
		{
			if (!registration_out)
				return STATUS_INVALID_PARAMETER;

			const auto addr = st->pool.allocate(0x40, pool_tag("PcwR"), true);

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			cpu.curr_addr_space()->write_mem<std::uint64_t>(registration_out, addr);
			THREAD_LOG_INFO("PcwRegister(info=0x{:X}) -> 0x{:X}", info, addr);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PoRegisterPowerSettingCallback",
		[st](vcpu& cpu, const addr_t device_object, const addr_t setting_guid,
			const addr_t callback, const addr_t context, const addr_t handle_out) -> NTSTATUS
		{
			const auto handle = st->pool.allocate(0x10, pool_tag("PoPw"), true);

			if (handle && handle_out)
				cpu.curr_addr_space()->write_mem<std::uint64_t>(handle_out, handle);

			THREAD_LOG_INFO("PoRegisterPowerSettingCallback(device=0x{:X}, guid=0x{:X}, "
				"callback=0x{:X}) -> 0x{:X}",
				device_object, setting_guid, callback, handle);

			(void)context;
			return handle ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
		});

	auto power_callback_stub = std::make_shared<addr_t>(0);
	auto power_callback_mtx = std::make_shared<std::mutex>();

	state.redirect_ntzw(mod, "PowerInformation",
		[st, power_callback_stub, power_callback_mtx](vcpu& cpu, const std::uint32_t level,
			const addr_t input, const std::uint32_t input_length, const addr_t output,
			const std::uint32_t output_length) -> NTSTATUS
		{
			
			
			
			if (level == 87)
			{
				THREAD_LOG_INFO("NtPowerInformation(level=87: sleep-study helper block) -> "
					"not supported");
				return STATUS_NOT_SUPPORTED;
			}

			if (level == 67 && output && output_length)
			{
				addr_t stub = 0;
				{
					std::scoped_lock lock(*power_callback_mtx);

					if (!*power_callback_stub)
					{
						auto& space = st->kernel_space();
						const auto page = space.alloc(0x1000,
							prot_rw | prot_exec | prot_supervisor);

						if (page)
						{
							const std::vector<std::uint8_t> ret_bytes(0x1000, 0xC3);
							space.write_mem(page, ret_bytes.data(), ret_bytes.size());

							st->emu().hook_code(page, page + 0xfff,
								[](vcpu& stub_cpu, const addr_t, std::size_t)
								{
									if (const auto conv = stub_cpu.emu()->call_conv())
										conv->ret(stub_cpu, std::uint64_t{ 0 });

									stub_cpu.set_pc(stub_cpu.emu()->arch()->ret_addr(stub_cpu));
								});

							*power_callback_stub = page;
						}
					}

					stub = *power_callback_stub;
				}

				if (stub && output_length <= 0x10000)
				{
					std::vector<std::uint8_t> callbacks(output_length, 0);

					for (std::size_t off = 0; off + sizeof(addr_t) <= callbacks.size();
						off += sizeof(addr_t))
						std::memcpy(callbacks.data() + off, &stub, sizeof(stub));

					cpu.curr_addr_space()->write_mem(output, callbacks.data(), callbacks.size());

					THREAD_LOG_INFO("NtPowerInformation(level=67: PDC callbacks) -> {} callback slot(s) "
						"-> stub 0x{:X}", callbacks.size() / sizeof(addr_t), stub);
					return STATUS_SUCCESS;
				}
			}

			if (output && output_length && output_length <= 0x10000)
			{
				std::vector<std::uint8_t> zeros(output_length);
				cpu.curr_addr_space()->write_mem(output, zeros.data(), zeros.size());
			}

			THREAD_LOG_INFO("NtPowerInformation(level={}, in=0x{:X}/{}, out=0x{:X}/{}) -> 0",
				level, input, input_length, output, output_length);
			return STATUS_SUCCESS;
		});

	
	
	
	auto lookaside_alloc = [st](vcpu& cpu, const addr_t lookaside,
		const std::string_view who) -> addr_t
	{
		if (!lookaside)
			return 0;

		auto& space = *cpu.curr_addr_space();
		const auto list = space.read_mem<_GENERAL_LOOKASIDE_POOL>(lookaside);
		const auto size = list.Size ? static_cast<std::size_t>(list.Size) : std::size_t{0x10};
		const auto tag = list.Tag ? list.Tag : pool_tag("Look");
		const auto addr = st->pool.allocate(size, tag, true);

		THREAD_LOG_INFO("{}(0x{:X}, size={}, tag='{}') -> 0x{:X}",
			who, lookaside, size, pool_tag_name(tag), addr);

		return addr;
	};

	auto lookaside_free = [st](vcpu&, const addr_t lookaside, const addr_t entry,
		const std::string_view who)
	{
		if (!entry)
		{
			THREAD_LOG_INFO("{}: null pointer, nothing to free", who);
			return;
		}

		if (const auto freed = st->pool.free(entry))
			THREAD_LOG_INFO("{}(0x{:X}, 0x{:X}): {} bytes",
				who, lookaside, entry, freed->size);
		else
			THREAD_LOG_WARN("{}: 0x{:X} was not allocated here", who, entry);
	};

	state.redirect(mod, "ExAllocateFromNPagedLookasideList",
		[lookaside_alloc](vcpu& cpu, const addr_t lookaside) -> addr_t
		{
			return lookaside_alloc(cpu, lookaside, "ExAllocateFromNPagedLookasideList");
		});

	state.redirect(mod, "ExAllocateFromPagedLookasideList",
		[lookaside_alloc](vcpu& cpu, const addr_t lookaside) -> addr_t
		{
			return lookaside_alloc(cpu, lookaside, "ExAllocateFromPagedLookasideList");
		});

	state.redirect(mod, "ExFreeToNPagedLookasideList",
		[lookaside_free](vcpu& cpu, const addr_t lookaside, const addr_t entry)
		{
			lookaside_free(cpu, lookaside, entry, "ExFreeToNPagedLookasideList");
		});

	state.redirect(mod, "ExFreeToPagedLookasideList",
		[lookaside_free](vcpu& cpu, const addr_t lookaside, const addr_t entry)
		{
			lookaside_free(cpu, lookaside, entry, "ExFreeToPagedLookasideList");
		});

	state.redirect(mod, "ExDeleteNPagedLookasideList",
		[lookaside_alloc](vcpu&, const addr_t lookaside)
		{
			THREAD_LOG_INFO("ExDeleteNPagedLookasideList(0x{:X})", lookaside);
		});

	state.redirect(mod, "ExDeletePagedLookasideList",
		[lookaside_alloc](vcpu&, const addr_t lookaside)
		{
			THREAD_LOG_INFO("ExDeletePagedLookasideList(0x{:X})", lookaside);
		});

	state.redirect(mod, "ExAllocateFromLookasideListEx",
		[lookaside_alloc](vcpu& cpu, const addr_t lookaside) -> addr_t
		{
			return lookaside_alloc(cpu, lookaside, "ExAllocateFromLookasideListEx");
		});

	state.redirect(mod, "ExFreeToLookasideListEx",
		[lookaside_free](vcpu& cpu, const addr_t lookaside, const addr_t entry)
		{
			lookaside_free(cpu, lookaside, entry, "ExFreeToLookasideListEx");
		});

	state.redirect(mod, "ExDeleteLookasideListEx",
		[lookaside_alloc](vcpu&, const addr_t lookaside)
		{
			THREAD_LOG_INFO("ExDeleteLookasideListEx(0x{:X})", lookaside);
		});

	
	
	
	const auto driver_extensions = std::make_shared<std::map<std::pair<addr_t, addr_t>, addr_t>>();
	const auto driver_extensions_mtx = std::make_shared<std::mutex>();

	state.redirect(mod, "IoAllocateDriverObjectExtension",
		[st, driver_extensions, driver_extensions_mtx](vcpu& cpu, const addr_t driver_object,
			const addr_t key, const std::uint32_t size, const addr_t extension_out) -> NTSTATUS
		{
			if (!driver_object || !key || !extension_out)
				return STATUS_INVALID_PARAMETER;

			{
				std::scoped_lock lock(*driver_extensions_mtx);

				if (const auto it = driver_extensions->find({ driver_object, key });
					it != driver_extensions->end())
				{
					cpu.curr_addr_space()->write_mem<std::uint64_t>(extension_out, it->second);
					THREAD_LOG_INFO("IoAllocateDriverObjectExtension(driver=0x{:X}, key=0x{:X}): "
						"already exists at 0x{:X}", driver_object, key, it->second);
					return STATUS_SUCCESS;
				}
			}

			const auto addr = st->pool.allocate(size ? size : 1, pool_tag("IoEx"), true);

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			{
				std::scoped_lock lock(*driver_extensions_mtx);
				(*driver_extensions)[{ driver_object, key }] = addr;
			}

			cpu.curr_addr_space()->write_mem<std::uint64_t>(extension_out, addr);

			THREAD_LOG_INFO("IoAllocateDriverObjectExtension(driver=0x{:X}, key=0x{:X}, size={}) "
				"-> 0x{:X}", driver_object, key, size, addr);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoGetDriverObjectExtension",
		[driver_extensions, driver_extensions_mtx](vcpu&, const addr_t driver_object,
			const addr_t key) -> addr_t
		{
			addr_t addr = 0;

			{
				std::scoped_lock lock(*driver_extensions_mtx);

				if (const auto it = driver_extensions->find({ driver_object, key });
					it != driver_extensions->end())
					addr = it->second;
			}

			THREAD_LOG_INFO("IoGetDriverObjectExtension(driver=0x{:X}, key=0x{:X}) -> 0x{:X}",
				driver_object, key, addr);

			return addr;
		});

	
	
	state.redirect(mod, "RtlDeleteHashTable",
		[st](vcpu&, const addr_t table)
		{
			if (table && st->pool.free(table))
				THREAD_LOG_INFO("RtlDeleteHashTable(0x{:X})", table);
			else
				THREAD_LOG_INFO("RtlDeleteHashTable(0x{:X}): not a live table", table);
		});

	state.redirect(mod, "RtlInitWeakEnumerationHashTable",
		[](vcpu&, const addr_t table, const addr_t context)
		{
			THREAD_LOG_INFO("RtlInitWeakEnumerationHashTable(0x{:X}, context=0x{:X})", table, context);
		});

	state.redirect(mod, "RtlInitEnumerationHashTable",
		[](vcpu&, const addr_t table, const addr_t context)
		{
			THREAD_LOG_INFO("RtlInitEnumerationHashTable(0x{:X}, context=0x{:X})", table, context);
		});

	state.redirect(mod, "RtlEnumerateEntryHashTable",
		[](vcpu&, const addr_t table, const addr_t context) -> addr_t
		{
			THREAD_LOG_INFO("RtlEnumerateEntryHashTable(0x{:X}, context=0x{:X}) -> none",
				table, context);
			return 0;
		});

	state.redirect(mod, "RtlEndEnumerationHashTable",
		[](vcpu&, const addr_t table, const addr_t context)
		{
			THREAD_LOG_INFO("RtlEndEnumerationHashTable(0x{:X}, context=0x{:X})", table, context);
		});

	state.redirect(mod, "RtlInsertEntryHashTable",
		[](vcpu&, const addr_t table, const addr_t entry, const std::uint32_t signature,
			const addr_t context) -> bool
		{
			THREAD_LOG_INFO("RtlInsertEntryHashTable(0x{:X}, entry=0x{:X}, signature=0x{:X}) "
				"-> false: nothing here keeps hash table entries", table, entry, signature);
			return false;
		});

	state.redirect(mod, "RtlLookupEntryHashTable",
		[](vcpu&, const addr_t table, const std::uint32_t key, const addr_t context) -> addr_t
		{
			THREAD_LOG_INFO("RtlLookupEntryHashTable(0x{:X}, key=0x{:X}, context=0x{:X}) -> none",
				table, key, context);
			return 0;
		});

	state.redirect(mod, "RtlRemoveEntryHashTable",
		[](vcpu&, const addr_t table, const addr_t entry, const addr_t context) -> addr_t
		{
			THREAD_LOG_INFO("RtlRemoveEntryHashTable(0x{:X}, entry=0x{:X}) -> none", table, entry);
			return 0;
		});

	state.redirect(mod, "RtlRbInsertNodeEx",
		[](vcpu& cpu, const addr_t tree, const addr_t parent, const std::uint8_t right,
			const addr_t node) -> void
		{
			if (!tree || !node || right > 1)
				return;

			auto& space = *cpu.curr_addr_space();

			constexpr addr_t parent_mask = 3;
			constexpr addr_t left_off = 0x0;
			constexpr addr_t right_off = 0x8;
			constexpr addr_t parent_off = 0x10;

			const auto child_off = [](const bool is_right)
			{
				return is_right ? right_off : left_off;
			};

			const auto rd = [&space](const addr_t a)
			{
				return space.read_mem<std::uint64_t>(a);
			};

			const auto wr = [&space](const addr_t a, const std::uint64_t v)
			{
				space.write_mem<std::uint64_t>(a, v);
			};

			const auto parent_of = [&rd](const addr_t n)
			{
				return static_cast<addr_t>(rd(n + parent_off) & ~parent_mask);
			};

			const auto is_red = [&rd](const addr_t n)
			{
				return (rd(n + parent_off) & 1) != 0;
			};

			const auto set_parent = [&rd, &wr](const addr_t n, const addr_t p)
			{
				wr(n + parent_off, (rd(n + parent_off) & parent_mask) | p);
			};

			const auto set_red = [&rd, &wr](const addr_t n, const bool red)
			{
				wr(n + parent_off, (rd(n + parent_off) & ~1ULL) | (red ? 1ULL : 0ULL));
			};

			auto rotate = [&](const addr_t n, const bool to_right)
			{
				const auto child = static_cast<addr_t>(rd(n + child_off(!to_right)));

				if (!child)
					return;

				const auto p = parent_of(n);

				if (!p)
					wr(tree, child);
				else if (static_cast<addr_t>(rd(p + left_off)) == n)
					wr(p + left_off, child);
				else
					wr(p + right_off, child);

				const auto moved = static_cast<addr_t>(rd(child + child_off(to_right)));

				wr(n + child_off(!to_right), moved);

				if (moved)
					set_parent(moved, n);

				wr(child + child_off(to_right), n);
				set_parent(child, p);
				set_parent(n, child);
			};

			wr(node + left_off, 0);
			wr(node + right_off, 0);
			wr(node + parent_off, parent);

			if (!parent)
			{
				wr(tree, node);
				wr(tree + 0x8, node);

				THREAD_LOG_INFO("RtlRbInsertNodeEx(tree=0x{:X}, parent=0x0, right={}, "
					"node=0x{:X}): new root", tree, right, node);

				return;
			}

			const auto dir = right != 0;

			if (rd(parent + child_off(dir)))
			{
				THREAD_LOG_WARN("RtlRbInsertNodeEx: parent 0x{:X} already has a {} child",
					parent, dir ? "right" : "left");
				return;
			}

			set_red(node, true);
			wr(parent + child_off(dir), node);

			if (static_cast<addr_t>(rd(tree + 0x8)) == parent
				&& static_cast<addr_t>(rd(parent + left_off)) == node)
				wr(tree + 0x8, node);

			addr_t p = parent;
			addr_t n = node;
			addr_t gp = parent_of(p);

			while (is_red(p))
			{
				if (!gp)
					break;

				const bool p_right = static_cast<addr_t>(rd(gp + right_off)) == p;
				const auto uncle = static_cast<addr_t>(rd(gp + child_off(!p_right)));

				if (uncle && is_red(uncle))
				{
					n = gp;
					set_red(n, !is_red(n));

					const auto nl = static_cast<addr_t>(rd(n + left_off));
					const auto nr = static_cast<addr_t>(rd(n + right_off));

					if (nl)
						set_red(nl, !is_red(nl));

					if (nr)
						set_red(nr, !is_red(nr));

					p = parent_of(n);

					if (!p)
						break;

					gp = parent_of(p);
					continue;
				}

				if (n == static_cast<addr_t>(rd(p + child_off(!p_right))))
				{
					n = p;
					rotate(n, p_right);
					p = parent_of(n);
					gp = parent_of(p);
				}

				set_red(p, false);
				set_red(gp, true);
				rotate(gp, !p_right);
			}

			const auto root = static_cast<addr_t>(rd(tree));

			if (root)
				set_red(root, false);

			THREAD_LOG_INFO("RtlRbInsertNodeEx(tree=0x{:X}, parent=0x{:X}, right={}, "
				"node=0x{:X})", tree, parent, right, node);
		});

	state.redirect(mod, "RtlRbRemoveNode",
		[](vcpu& cpu, const addr_t tree, const addr_t node) -> void
		{
			if (!tree || !node)
				return;

			auto& space = *cpu.curr_addr_space();

			constexpr addr_t parent_mask = 3;
			constexpr addr_t left_off = 0x0;
			constexpr addr_t right_off = 0x8;
			constexpr addr_t parent_off = 0x10;

			const auto child_off = [](const bool is_right)
			{
				return is_right ? right_off : left_off;
			};

			const auto rd = [&space](const addr_t a)
			{
				return space.read_mem<std::uint64_t>(a);
			};

			const auto wr = [&space](const addr_t a, const std::uint64_t v)
			{
				space.write_mem<std::uint64_t>(a, v);
			};

			const auto parent_of = [&rd](const addr_t n)
			{
				return static_cast<addr_t>(rd(n + parent_off) & ~parent_mask);
			};

			const auto is_red = [&rd](const addr_t n)
			{
				return (rd(n + parent_off) & 1) != 0;
			};

			const auto set_parent = [&rd, &wr](const addr_t n, const addr_t p)
			{
				wr(n + parent_off, (rd(n + parent_off) & parent_mask) | p);
			};

			const auto set_red = [&rd, &wr](const addr_t n, const bool red)
			{
				wr(n + parent_off, (rd(n + parent_off) & ~1ULL) | (red ? 1ULL : 0ULL));
			};

			auto rotate = [&](const addr_t n, const bool to_right)
			{
				const auto child = static_cast<addr_t>(rd(n + child_off(!to_right)));

				if (!child)
					return;

				const auto p = parent_of(n);

				if (!p)
					wr(tree, child);
				else if (static_cast<addr_t>(rd(p + left_off)) == n)
					wr(p + left_off, child);
				else
					wr(p + right_off, child);

				const auto moved = static_cast<addr_t>(rd(child + child_off(to_right)));

				wr(n + child_off(!to_right), moved);

				if (moved)
					set_parent(moved, n);

				wr(child + child_off(to_right), n);
				set_parent(child, p);
				set_parent(n, child);
			};

			addr_t iter = 0;

			if (rd(node + right_off)
				&& (rd(node + left_off) || static_cast<addr_t>(rd(tree + 0x8)) == node))
			{
				for (iter = static_cast<addr_t>(rd(node + right_off));
					rd(iter + left_off); iter = rd(iter + left_off))
				{
				}

				if (static_cast<addr_t>(rd(tree + 0x8)) == node)
					wr(tree + 0x8, iter);
			}
			else if (static_cast<addr_t>(rd(tree + 0x8)) == node)
			{
				wr(tree + 0x8, parent_of(node));
			}

			if (!iter || !rd(node + left_off))
				iter = node;

			addr_t child = rd(iter + left_off)
				? static_cast<addr_t>(rd(iter + left_off))
				: static_cast<addr_t>(rd(iter + right_off));
			addr_t parent = parent_of(iter);

			if (!parent)
				wr(tree, child);
			else if (iter == static_cast<addr_t>(rd(parent + left_off)))
				wr(parent + left_off, child);
			else
				wr(parent + right_off, child);

			if (child)
				set_parent(child, parent);

			const bool need_fixup = !is_red(iter);

			if (node != iter)
			{
				const auto copy_left = rd(node + left_off);
				const auto copy_right = rd(node + right_off);
				const auto copy_parent = rd(node + parent_off);

				wr(iter + left_off, copy_left);
				wr(iter + right_off, copy_right);
				wr(iter + parent_off, copy_parent);

				const auto w = parent_of(iter);

				if (!w)
					wr(tree, iter);
				else if (node == static_cast<addr_t>(rd(w + left_off)))
					wr(w + left_off, iter);
				else
					wr(w + right_off, iter);

				if (rd(iter + right_off))
					set_parent(static_cast<addr_t>(rd(iter + right_off)), iter);

				if (rd(iter + left_off))
					set_parent(static_cast<addr_t>(rd(iter + left_off)), iter);

				if (parent == node)
					parent = iter;
			}

			if (!need_fixup)
			{
				const auto root = static_cast<addr_t>(rd(tree));

				if (root)
					set_red(root, false);

				THREAD_LOG_INFO("RtlRbRemoveNode(tree=0x{:X}, node=0x{:X})", tree, node);
				return;
			}

			while (parent && !(child && is_red(child)))
			{
				const bool is_right = child == static_cast<addr_t>(rd(parent + right_off));
				addr_t w = rd(parent + child_off(!is_right));

				if (!w)
					break;

				if (is_red(w))
				{
					set_red(w, false);
					set_red(parent, true);
					rotate(parent, is_right);
					w = rd(parent + child_off(!is_right));

					if (!w)
						break;
				}

				const auto wl = rd(w + left_off);
				const auto wr_ = rd(w + right_off);

				if ((wl && is_red(static_cast<addr_t>(wl)))
					|| (wr_ && is_red(static_cast<addr_t>(wr_))))
				{
					const auto near = rd(w + child_off(!is_right));

					if (!(near && is_red(static_cast<addr_t>(near))))
					{
						const auto far = rd(w + child_off(is_right));

						if (far)
							set_red(static_cast<addr_t>(far), false);

						set_red(w, true);
						rotate(w, !is_right);
						w = rd(parent + child_off(!is_right));

						if (!w)
							break;
					}

					set_red(w, is_red(parent));
					set_red(parent, false);

					const auto far = rd(w + child_off(!is_right));

					if (far)
						set_red(static_cast<addr_t>(far), false);

					rotate(parent, is_right);
					child = 0;
					break;
				}

				set_red(w, true);
				child = parent;
				parent = parent_of(child);
			}

			if (child)
				set_red(child, false);

			const auto root = static_cast<addr_t>(rd(tree));

			if (root)
				set_red(root, false);

			THREAD_LOG_INFO("RtlRbRemoveNode(tree=0x{:X}, node=0x{:X})", tree, node);
		});

	state.redirect(mod, "RtlGetSuiteMask",
		[](vcpu&) -> std::uint32_t
		{
			THREAD_LOG_INFO("RtlGetSuiteMask() -> 0x{:X}", win_suite_mask);

			return win_suite_mask;
		});

	state.redirect(mod, "PsGetProcessDxgProcess",
		[](vcpu&, emu_object<_EPROCESS> process) -> addr_t
		{
			if (!process)
			{
				THREAD_LOG_WARN("PsGetProcessDxgProcess: null process");
				return 0;
			}

			const auto dxg = guest_va(process.field(&_EPROCESS::DxgProcess).read());

			THREAD_LOG_INFO("PsGetProcessDxgProcess(0x{:X}) -> 0x{:X}",
				process.address(), dxg);

			return dxg;
		});

	state.redirect(mod, "PsSetProcessDxgProcess",
		[](vcpu&, emu_object<_EPROCESS> process, addr_t dxg)
		{
			if (!process)
			{
				THREAD_LOG_WARN("PsSetProcessDxgProcess: null process");
				return;
			}

			process.field(&_EPROCESS::DxgProcess)
				.write(reinterpret_cast<void*>(static_cast<std::uintptr_t>(dxg)));

			THREAD_LOG_INFO("PsSetProcessDxgProcess(0x{:X}, 0x{:X})",
				process.address(), dxg);
		});

	state.redirect(mod, "RtlIsNtDdiVersionAvailable",
		[](vcpu&, const std::uint32_t version) -> std::uint8_t
		{
			constexpr std::uint32_t current_ntddi = 0x0A00000F;
			const bool available = version <= current_ntddi;

			THREAD_LOG_INFO("RtlIsNtDdiVersionAvailable(0x{:X}) -> {}", version,
				available);

			return available ? 1 : 0;
		});

	const auto avl_tables = std::make_shared<std::map<addr_t, std::vector<addr_t>>>();
	const auto avl_tables_mtx = std::make_shared<std::mutex>();

	state.redirect(mod, "RtlInitializeGenericTableAvl",
		[st, avl_tables, avl_tables_mtx](vcpu& cpu, const addr_t table, const addr_t compare_routine,
			const addr_t allocate_routine, const addr_t free_routine,
			const addr_t table_context)
		{
			if (!table)
				return;

			auto& space = *cpu.curr_addr_space();
			_RTL_AVL_TABLE info{};
			info.CompareRoutine = reinterpret_cast<void*>(compare_routine);
			info.AllocateRoutine = reinterpret_cast<void*>(allocate_routine);
			info.FreeRoutine = reinterpret_cast<void*>(free_routine);
			info.TableContext = reinterpret_cast<void*>(table_context);
			space.write_mem(table, &info, sizeof(info));

			{
				std::scoped_lock lock(*avl_tables_mtx);
				(*avl_tables)[table];
			}

			THREAD_LOG_INFO("RtlInitializeGenericTableAvl(table=0x{:X}, compare=0x{:X}, "
				"allocate=0x{:X}, free=0x{:X}, context=0x{:X})",
				table, compare_routine, allocate_routine, free_routine, table_context);
		});

	auto avl_insert = [st, avl_tables, avl_tables_mtx](vcpu& cpu, const addr_t table,
		const addr_t buffer, const std::uint32_t buffer_size, const addr_t new_element,
		const std::string_view who) -> addr_t
	{
		if (!table || !buffer)
			return 0;

		const auto size = std::max<std::size_t>(buffer_size, 1);
		const auto entry = st->pool.allocate(size, pool_tag("AvlT"), true);

		if (!entry)
			return 0;

		auto& space = *cpu.curr_addr_space();
		std::vector<std::uint8_t> bytes(size, 0);
		space.read_mem(buffer, bytes.data(), std::min<std::size_t>(buffer_size, size));
		space.write_mem(entry, bytes.data(), bytes.size());

		{
			std::scoped_lock lock(*avl_tables_mtx);
			(*avl_tables)[table].push_back(entry);
		}

		if (new_element)
			space.write_mem<std::uint8_t>(new_element, 1);

		{
			
			std::size_t count = 0;
			{
				std::scoped_lock lock(*avl_tables_mtx);
				count = (*avl_tables)[table].size();
			}
			space.write_mem<std::uint32_t>(table + offsetof(_RTL_AVL_TABLE, NumberGenericTableElements),
				static_cast<std::uint32_t>(count));
		}

		THREAD_LOG_INFO("{}(table=0x{:X}, buffer=0x{:X}, size={}) -> 0x{:X}",
			who, table, buffer, buffer_size, entry);

		return entry;
	};

	state.redirect(mod, "RtlInsertElementGenericTableAvl",
		[avl_insert](vcpu& cpu, const addr_t table, const addr_t buffer,
			const std::uint32_t buffer_size, const addr_t new_element) -> addr_t
		{
			return avl_insert(cpu, table, buffer, buffer_size, new_element,
				"RtlInsertElementGenericTableAvl");
		});

	state.redirect(mod, "RtlInsertElementGenericTableFullAvl",
		[avl_insert](vcpu& cpu, const addr_t table, const addr_t buffer,
			const std::uint32_t buffer_size, const addr_t new_element, const addr_t node_or_parent,
			const addr_t parent_or_node) -> addr_t
		{
			(void)node_or_parent;
			(void)parent_or_node;
			return avl_insert(cpu, table, buffer, buffer_size, new_element,
				"RtlInsertElementGenericTableFullAvl");
		});

	state.redirect(mod, "RtlLookupElementGenericTableAvl",
		[](vcpu&, const addr_t table, const addr_t buffer) -> addr_t
		{
			THREAD_LOG_INFO("RtlLookupElementGenericTableAvl(table=0x{:X}, buffer=0x{:X}) -> none",
				table, buffer);
			return 0;
		});

	state.redirect(mod, "RtlLookupFirstMatchingElementGenericTableAvl",
		[](vcpu&, const addr_t table, const addr_t buffer, const addr_t restart_key) -> addr_t
		{
			THREAD_LOG_INFO("RtlLookupFirstMatchingElementGenericTableAvl(table=0x{:X}, "
				"buffer=0x{:X}, restart=0x{:X}) -> none", table, buffer, restart_key);
			return 0;
		});

	state.redirect(mod, "RtlDeleteElementGenericTableAvl",
		[](vcpu&, const addr_t table, const addr_t buffer) -> std::uint8_t
		{
			THREAD_LOG_INFO("RtlDeleteElementGenericTableAvl(table=0x{:X}, buffer=0x{:X}) -> false",
				table, buffer);
			return 0;
		});

	state.redirect(mod, "RtlGetElementGenericTableAvl",
		[avl_tables, avl_tables_mtx](vcpu&, const addr_t table, const std::uint32_t index) -> addr_t
		{
			addr_t entry = 0;
			{
				std::scoped_lock lock(*avl_tables_mtx);

				if (const auto it = avl_tables->find(table); it != avl_tables->end()
					&& index < it->second.size())
					entry = it->second[index];
			}

			THREAD_LOG_INFO("RtlGetElementGenericTableAvl(table=0x{:X}, index={}) -> 0x{:X}",
				table, index, entry);
			return entry;
		});

	state.redirect(mod, "RtlNumberGenericTableElementsAvl",
		[avl_tables, avl_tables_mtx](vcpu&, const addr_t table) -> std::uint32_t
		{
			std::size_t count = 0;
			{
				std::scoped_lock lock(*avl_tables_mtx);

				if (const auto it = avl_tables->find(table); it != avl_tables->end())
					count = it->second.size();
			}

			THREAD_LOG_INFO("RtlNumberGenericTableElementsAvl(table=0x{:X}) -> {}", table, count);
			return static_cast<std::uint32_t>(count);
		});

	state.redirect(mod, "RtlIsGenericTableEmptyAvl",
		[avl_tables, avl_tables_mtx](vcpu&, const addr_t table) -> std::uint8_t
		{
			bool empty = true;
			{
				std::scoped_lock lock(*avl_tables_mtx);

				if (const auto it = avl_tables->find(table); it != avl_tables->end())
					empty = it->second.empty();
			}

			THREAD_LOG_INFO("RtlIsGenericTableEmptyAvl(table=0x{:X}) -> {}", table, empty);
			return empty ? 1 : 0;
		});

	state.redirect(mod, "RtlEnumerateGenericTableAvl",
		[](vcpu&, const addr_t table, const std::uint8_t restart) -> addr_t
		{
			THREAD_LOG_INFO("RtlEnumerateGenericTableAvl(table=0x{:X}, restart={}) -> none",
				table, restart);
			return 0;
		});

	state.redirect(mod, "RtlEnumerateGenericTableWithoutSplayingAvl",
		[](vcpu&, const addr_t table, const addr_t restart_key) -> addr_t
		{
			THREAD_LOG_INFO("RtlEnumerateGenericTableWithoutSplayingAvl(table=0x{:X}, "
				"restart=0x{:X}) -> none", table, restart_key);
			return 0;
		});

	
	
	state.redirect(mod, "RtlInitializeGenericTable",
		[st, avl_tables, avl_tables_mtx](vcpu&, const addr_t table, const addr_t compare_routine,
			const addr_t allocate_routine, const addr_t free_routine, const addr_t table_context)
		{
			if (table)
			{
				std::scoped_lock lock(*avl_tables_mtx);
				(*avl_tables)[table];
			}

			THREAD_LOG_INFO("RtlInitializeGenericTable(table=0x{:X}, compare=0x{:X}, "
				"allocate=0x{:X}, free=0x{:X}, context=0x{:X})",
				table, compare_routine, allocate_routine, free_routine, table_context);
			(void)st;
		});

	state.redirect(mod, "RtlInsertElementGenericTable",
		[avl_insert](vcpu& cpu, const addr_t table, const addr_t buffer,
			const std::uint32_t buffer_size, const addr_t new_element) -> addr_t
		{
			return avl_insert(cpu, table, buffer, buffer_size, new_element,
				"RtlInsertElementGenericTable");
		});

	state.redirect(mod, "RtlInsertElementGenericTableFull",
		[avl_insert](vcpu& cpu, const addr_t table, const addr_t buffer,
			const std::uint32_t buffer_size, const addr_t new_element, const addr_t node_or_parent,
			const addr_t parent_or_node) -> addr_t
		{
			(void)node_or_parent;
			(void)parent_or_node;
			return avl_insert(cpu, table, buffer, buffer_size, new_element,
				"RtlInsertElementGenericTableFull");
		});

	state.redirect(mod, "RtlLookupElementGenericTable",
		[](vcpu&, const addr_t table, const addr_t buffer) -> addr_t
		{
			THREAD_LOG_INFO("RtlLookupElementGenericTable(table=0x{:X}, buffer=0x{:X}) -> none",
				table, buffer);
			return 0;
		});

	state.redirect(mod, "RtlDeleteElementGenericTable",
		[](vcpu&, const addr_t table, const addr_t buffer) -> std::uint8_t
		{
			THREAD_LOG_INFO("RtlDeleteElementGenericTable(table=0x{:X}, buffer=0x{:X}) -> false",
				table, buffer);
			return 0;
		});

	state.redirect(mod, "RtlNumberGenericTableElements",
		[avl_tables, avl_tables_mtx](vcpu&, const addr_t table) -> std::uint32_t
		{
			std::size_t count = 0;
			{
				std::scoped_lock lock(*avl_tables_mtx);

				if (const auto it = avl_tables->find(table); it != avl_tables->end())
					count = it->second.size();
			}

			THREAD_LOG_INFO("RtlNumberGenericTableElements(table=0x{:X}) -> {}", table, count);
			return static_cast<std::uint32_t>(count);
		});

	state.redirect(mod, "RtlIsGenericTableEmpty",
		[avl_tables, avl_tables_mtx](vcpu&, const addr_t table) -> std::uint8_t
		{
			bool empty = true;
			{
				std::scoped_lock lock(*avl_tables_mtx);

				if (const auto it = avl_tables->find(table); it != avl_tables->end())
					empty = it->second.empty();
			}

			THREAD_LOG_INFO("RtlIsGenericTableEmpty(table=0x{:X}) -> {}", table, empty);
			return empty ? 1 : 0;
		});

	state.redirect(mod, "RtlEnumerateGenericTable",
		[](vcpu&, const addr_t table, const std::uint8_t restart) -> addr_t
		{
			THREAD_LOG_INFO("RtlEnumerateGenericTable(table=0x{:X}, restart={}) -> none",
				table, restart);
			return 0;
		});

	state.redirect(mod, "RtlEnumerateGenericTableWithoutSplaying",
		[](vcpu&, const addr_t table, const addr_t restart_key) -> addr_t
		{
			THREAD_LOG_INFO("RtlEnumerateGenericTableWithoutSplaying(table=0x{:X}, "
				"restart=0x{:X}) -> none", table, restart_key);
			return 0;
		});

	
	state.redirect(mod, "ExDeleteTimer",
		[](vcpu&, const addr_t timer, const bool cancel, const bool wait,
			const addr_t parameters)
		{
			THREAD_LOG_INFO("ExDeleteTimer(0x{:X}, cancel={}, wait={}, parameters=0x{:X})",
				timer, cancel, wait, parameters);
		});

	state.redirect(mod, "KeQueryHighestNodeNumber",
		[](vcpu&) -> std::uint16_t
		{
			THREAD_LOG_INFO("KeQueryHighestNodeNumber() -> 0");
			return 0;
		});

	state.redirect(mod, "PsIsDiskCountersEnabled",
		[](vcpu&) -> std::uint8_t
		{
			THREAD_LOG_INFO("PsIsDiskCountersEnabled() -> false");
			return 0;
		});

	state.redirect(mod, "KeQueryNodeActiveAffinity",
		[](vcpu& cpu, const std::uint16_t node, const addr_t affinity_out,
			const addr_t count_out)
		{
			constexpr std::uint64_t active_mask = 0xF;
			auto& space = *cpu.curr_addr_space();

			if (affinity_out)
			{
				_GROUP_AFFINITY affinity{};
				affinity.Mask = active_mask;
				affinity.Group = 0;
				space.write_mem(affinity_out, &affinity, sizeof(affinity));
			}

			if (count_out)
				space.write_mem<std::uint16_t>(count_out, 4);

			THREAD_LOG_INFO("KeQueryNodeActiveAffinity(node={}) -> 4 cpu(s) in group 0", node);
		});

	state.redirect(mod, "KeQueryNodeActiveProcessorCount",
		[](vcpu&, const std::uint16_t node) -> std::uint32_t
		{
			THREAD_LOG_INFO("KeQueryNodeActiveProcessorCount(node={}) -> 4", node);
			return 4;
		});

	state.redirect(mod, "RtlNumberOfSetBitsUlongPtr",
		[](vcpu&, const std::uint64_t value) -> std::uint8_t
		{
			const auto bits = std::popcount(value);
			THREAD_LOG_INFO("RtlNumberOfSetBitsUlongPtr(0x{:X}) -> {}", value, bits);
			return static_cast<std::uint8_t>(bits);
		});

	state.redirect(mod, "WheaAddErrorSourceDeviceDriverV1",
		[st](vcpu&, const addr_t error_source, const addr_t context) -> NTSTATUS
		{
			
			static_cast<void>(st);
			THREAD_LOG_INFO("WheaAddErrorSourceDeviceDriverV1(source=0x{:X}, context=0x{:X}) -> 0: "
				"no hardware error occurs here", error_source, context);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlGetCompressionWorkSpaceSize",
		[](vcpu& cpu, const std::uint16_t compression_format, const addr_t compress_out,
			const addr_t decompress_out) -> NTSTATUS
		{
			constexpr std::uint32_t workspace = 0x10000;
			auto& space = *cpu.curr_addr_space();

			if (compress_out)
				space.write_mem<std::uint32_t>(compress_out, workspace);
			if (decompress_out)
				space.write_mem<std::uint32_t>(decompress_out, workspace);

			THREAD_LOG_INFO("RtlGetCompressionWorkSpaceSize(format={}) -> {} bytes each",
				compression_format, workspace);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "EtwWrite",
		[](vcpu&, const std::uint64_t reg_handle, const addr_t event_descriptor,
			const addr_t activity_id, const std::uint32_t user_data_count,
			const addr_t user_data) -> NTSTATUS
		{
			THREAD_LOG_INFO("EtwWrite(handle=0x{:X}, event=0x{:X}, datas={}) -> 0",
				reg_handle, event_descriptor, user_data_count);
			(void)activity_id;
			(void)user_data;
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "ExIsSoftBoot",
		[](vcpu&) -> std::uint8_t
		{
			THREAD_LOG_INFO("ExIsSoftBoot() -> false");
			return 0;
		});

	state.redirect(mod, "ExSubscribeWnfStateChange",
		[](vcpu&, const addr_t state_name, const addr_t name, const addr_t session_id,
			const addr_t callback, const addr_t context, const addr_t callback_context) -> NTSTATUS
		{
			THREAD_LOG_INFO("ExSubscribeWnfStateChange(name=0x{:X}, callback=0x{:X}) -> 0: "
				"no WNF state changes happen here", name, callback);
			(void)state_name;
			(void)session_id;
			(void)context;
			(void)callback_context;
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "ExQueryWnfStateData",
		[](vcpu& cpu, const addr_t state_name, const addr_t type_id, const addr_t explicit_scope,
			const addr_t change_stamp, const addr_t buffer,
			const addr_t buffer_size) -> NTSTATUS
		{
			auto& space = *cpu.curr_addr_space();

			if (change_stamp)
				space.write_mem<std::uint32_t>(change_stamp, 0);
			if (buffer_size)
				space.write_mem<std::uint32_t>(buffer_size, 0);

			THREAD_LOG_INFO("ExQueryWnfStateData(name=0x{:X}, type=0x{:X}, scope=0x{:X}, "
				"buffer=0x{:X}): nothing here publishes a state name",
				state_name, type_id, explicit_scope, buffer);

			return STATUS_OBJECT_NAME_NOT_FOUND;
		});

	state.redirect(mod, "FsRtlQueryMaximumVirtualDiskNestingLevel",
		[](vcpu&) -> std::uint32_t
		{
			THREAD_LOG_INFO("FsRtlQueryMaximumVirtualDiskNestingLevel() -> 1");
			return 1;
		});

	state.redirect(mod, "MmIsThisAnNtAsSystem",
		[](vcpu&) -> std::uint8_t
		{
			THREAD_LOG_INFO("MmIsThisAnNtAsSystem() -> false");
			return 0;
		});

	state.redirect(mod, "IoRegisterFileSystem",
		[](vcpu&, const addr_t device_object)
		{
			THREAD_LOG_INFO("IoRegisterFileSystem(device=0x{:X})", device_object);
		});

	state.redirect(mod, "IoRegisterPriorityCallback",
		[](vcpu&, const addr_t driver_object, const addr_t callback) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoRegisterPriorityCallback(driver=0x{:X}, callback=0x{:X}) -> 0",
				driver_object, callback);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoAllocateErrorLogEntry",
		[st](vcpu&, const addr_t device_object, const std::uint8_t entry_size) -> addr_t
		{
			const auto size = std::max<std::size_t>(entry_size, 0x40);
			const auto entry = st->pool.allocate(size, pool_tag("ErrL"), true);

			THREAD_LOG_INFO("IoAllocateErrorLogEntry(device=0x{:X}, size={}) -> 0x{:X}",
				device_object, entry_size, entry);
			return entry;
		});

	state.redirect(mod, "IoFreeErrorLogEntry",
		[st](vcpu&, const addr_t entry)
		{
			THREAD_LOG_INFO("IoFreeErrorLogEntry(0x{:X})", entry);
			st->pool.free(entry);
		});

	state.redirect(mod, "IoInitializeRemoveLockEx",
		[](vcpu& cpu, const addr_t remove_lock, const std::uint32_t allocate_tag,
			const std::uint32_t max_allowed, const std::uint32_t high_watermark,
			const std::uint32_t remlock_size)
		{
			if (remove_lock)
			{
				const auto size = std::min<std::size_t>(
					std::max<std::size_t>(remlock_size, sizeof(_IO_REMOVE_LOCK)), sizeof(_IO_REMOVE_LOCK));
				const std::vector<std::uint8_t> zeros(size, 0);
				cpu.curr_addr_space()->write_mem(remove_lock, zeros.data(), zeros.size());
			}

			THREAD_LOG_INFO("IoInitializeRemoveLockEx(0x{:X}, tag='{}', max={}, high={}, size={})",
				remove_lock, pool_tag_name(allocate_tag), max_allowed, high_watermark, remlock_size);
		});

	state.redirect(mod, "IoAttachDeviceToDeviceStack",
		[](vcpu& cpu, emu_object<_DEVICE_OBJECT> source_device,
			const addr_t target_device) -> addr_t
		{
			if (!source_device || !target_device)
				return 0;

			auto& space = *cpu.curr_addr_space();
			auto source = source_device.read();
			const auto target = emu_object<_DEVICE_OBJECT>(space, target_device).read();

			source.AttachedDevice = guest_ptr<_DEVICE_OBJECT>(target_device);
			source.StackSize = static_cast<char>(target.StackSize + 1);
			source_device.write(source);

			THREAD_LOG_INFO("IoAttachDeviceToDeviceStack(source=0x{:X}, target=0x{:X}) -> 0x{:X}",
				source_device.address(), target_device, target_device);
			return target_device;
		});

	state.redirect(mod, "IoDetachDevice",
		[](vcpu&, emu_object<_DEVICE_OBJECT> target_device)
		{
			THREAD_LOG_INFO("IoDetachDevice(0x{:X})", target_device.address());
		});

	state.redirect(mod, "IoRegisterDeviceInterface",
		[](vcpu& cpu, const addr_t physical_device, const addr_t class_guid,
			const addr_t reference_string, emu_object<_UNICODE_STRING> symbolic_link_out) -> NTSTATUS
		{
			if (symbolic_link_out)
			{
				_UNICODE_STRING empty{};
				symbolic_link_out.write(empty);
			}

			THREAD_LOG_INFO("IoRegisterDeviceInterface(device=0x{:X}, guid=0x{:X}) -> success: "
				"no interface name here", physical_device, class_guid);
			(void)reference_string;
			(void)cpu;
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoSetDeviceInterfaceState",
		[](vcpu&, const addr_t symbolic_link, const bool enable) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoSetDeviceInterfaceState(link=0x{:X}, enable={}) -> success: "
				"no interface state here", symbolic_link, enable);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoRegisterLastChanceShutdownNotification",
		[](vcpu&, const addr_t device_object) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoRegisterLastChanceShutdownNotification(device=0x{:X}) -> success: "
				"nothing here shuts down", device_object);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoInvalidateDeviceState",
		[](vcpu&, const addr_t physical_device)
		{
			THREAD_LOG_INFO("IoInvalidateDeviceState(device=0x{:X}): no PnP manager here",
				physical_device);
		});

	state.redirect(mod, "ExGetSystemFirmwareTable",
		[](vcpu&, const std::uint32_t provider, const std::uint32_t table_id,
			const addr_t buffer, const std::uint32_t buffer_size) -> std::uint32_t
		{
			THREAD_LOG_INFO("ExGetSystemFirmwareTable(provider=0x{:X}, id=0x{:X}, size={}): "
				"no firmware table here", provider, table_id, buffer_size);
			(void)buffer;
			return 0;
		});

	state.redirect(mod, "IoCsqInitialize",
		[](vcpu&, const addr_t csq, const addr_t insert_irp, const addr_t remove_irp,
			const addr_t peek_next_irp, const addr_t acquire_lock, const addr_t release_lock,
			const addr_t complete_canceled_irp) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoCsqInitialize(csq=0x{:X}, insert=0x{:X}, remove=0x{:X}): "
				"no irps go through this queue", csq, insert_irp, remove_irp);
			(void)peek_next_irp;
			(void)acquire_lock;
			(void)release_lock;
			(void)complete_canceled_irp;
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoCsqInitializeEx",
		[](vcpu&, const addr_t csq, const addr_t insert_irp, const addr_t remove_irp,
			const addr_t peek_next_irp, const addr_t acquire_lock, const addr_t release_lock,
			const addr_t complete_canceled_irp) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoCsqInitializeEx(csq=0x{:X}, insert=0x{:X}, remove=0x{:X}): "
				"no irps go through this queue", csq, insert_irp, remove_irp);
			(void)peek_next_irp;
			(void)acquire_lock;
			(void)release_lock;
			(void)complete_canceled_irp;
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoCsqInsertIrp",
		[](vcpu&, const addr_t csq, const addr_t irp, const addr_t context) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoCsqInsertIrp(csq=0x{:X}, irp=0x{:X}) -> no irp path", csq, irp);
			(void)context;
			return STATUS_UNSUCCESSFUL;
		});

	state.redirect(mod, "IoCsqInsertIrpEx",
		[](vcpu&, const addr_t csq, const addr_t irp, const addr_t context,
			const addr_t return_status) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoCsqInsertIrpEx(csq=0x{:X}, irp=0x{:X}) -> no irp path", csq, irp);
			(void)context;
			(void)return_status;
			return STATUS_UNSUCCESSFUL;
		});

	state.redirect(mod, "IoCsqRemoveNextIrp",
		[](vcpu&, const addr_t csq, const addr_t peek_context) -> addr_t
		{
			THREAD_LOG_INFO("IoCsqRemoveNextIrp(csq=0x{:X}) -> none", csq);
			(void)peek_context;
			return 0;
		});

	state.redirect(mod, "IoCsqRemoveIrp",
		[](vcpu&, const addr_t csq, const addr_t context) -> addr_t
		{
			THREAD_LOG_INFO("IoCsqRemoveIrp(csq=0x{:X}, context=0x{:X}) -> none", csq, context);
			return 0;
		});

	state.redirect(mod, "IoReportDetectedDevice",
		[st](vcpu&, const addr_t driver_object, const addr_t interface_type, const addr_t bus_number,
			const addr_t slot_number, const addr_t resource_list, const addr_t resource_requirements,
			const addr_t raw_device, emu_object<addr_t> device_object_out) -> NTSTATUS
		{
			auto& space = st->kernel_space();

			auto host = std::make_shared<device_host>();
			host->driver_object = driver_object;

			const auto body_size = sizeof(_DEVICE_OBJECT) + 0x100;
			const std::vector<std::uint8_t> body(body_size, 0);
			const auto addr = st->objs.create_object(0, body.data(), body.size(),
				std::move(host), prot_rw | prot_supervisor);

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			_DEVICE_OBJECT device{};
			device.Type = io_type_device;
			device.Size = static_cast<unsigned short>(body_size);
			device.ReferenceCount = 1;
			device.DriverObject = guest_ptr<_DRIVER_OBJECT>(driver_object);
			device.DeviceType = 0x22;
			device.StackSize = 1;
			device.DeviceExtension = guest_ptr<void>(addr + sizeof(_DEVICE_OBJECT));

			emu_object<_DEVICE_OBJECT>(space, addr).write(device);
			if (device_object_out)
				device_object_out.write(addr);

			THREAD_LOG_INFO("IoReportDetectedDevice(driver=0x{:X}, bus={}, slot={}) -> device=0x{:X}: "
				"no PnP manager here, the device stays idle",
				driver_object, bus_number, slot_number, addr);
			(void)interface_type;
			(void)resource_list;
			(void)resource_requirements;
			(void)raw_device;
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PoRegisterCoalescingCallback",
		[](vcpu&, const addr_t callback, const addr_t context, const addr_t handle_out,
			const addr_t callback_context) -> NTSTATUS
		{
			THREAD_LOG_INFO("PoRegisterCoalescingCallback(callback=0x{:X}, context=0x{:X}) -> 0: "
				"nothing here coalesces timers", callback, context);
			(void)handle_out;
			(void)callback_context;
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PoSetHiberRange",
		[](vcpu&, const addr_t context, const addr_t start, const addr_t length,
			const std::uint32_t flags, const std::uint32_t tag)
		{
			THREAD_LOG_INFO("PoSetHiberRange(context=0x{:X}, start=0x{:X}, length=0x{:X}, flags=0x{:X})",
				context, start, length, flags);
			(void)tag;
		});

	state.redirect(mod, "RtlInitializeUnicodePrefix",
		[](vcpu&, const addr_t prefix_table)
		{
			THREAD_LOG_INFO("RtlInitializeUnicodePrefix(0x{:X})", prefix_table);
		});

	state.redirect(mod, "RtlInsertUnicodePrefix",
		[](vcpu&, const addr_t prefix_table, const addr_t prefix_entry) -> addr_t
		{
			THREAD_LOG_INFO("RtlInsertUnicodePrefix(0x{:X}, 0x{:X}) -> none", prefix_table, prefix_entry);
			return 0;
		});

	state.redirect(mod, "RtlRemoveUnicodePrefix",
		[](vcpu&, const addr_t prefix_table, const addr_t prefix_entry)
		{
			THREAD_LOG_INFO("RtlRemoveUnicodePrefix(0x{:X}, 0x{:X})", prefix_table, prefix_entry);
		});

	state.redirect(mod, "ExUuidCreate",
		[](vcpu& cpu, const addr_t uuid_out) -> NTSTATUS
		{
			if (!uuid_out)
				return STATUS_INVALID_PARAMETER;

			static std::atomic<std::uint64_t> counter{ 1 };
			const auto n = counter.fetch_add(1, std::memory_order_relaxed);
			std::uint64_t part[2] = {
				0x4b6d6b37ULL ^ (n * 0x9E3779B97F4A7C15ULL),
				0x9c3c4a11ULL ^ (n * 0xBF58476D1CE4E5B9ULL),
			};

			cpu.curr_addr_space()->write_mem(uuid_out, part, sizeof(part));
			THREAD_LOG_INFO("ExUuidCreate(0x{:X}) -> new uuid", uuid_out);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PsSetCreateProcessNotifyRoutineEx2",
		[](vcpu&, const addr_t notify_routine, const std::uint8_t remove) -> NTSTATUS
		{
			THREAD_LOG_INFO("PsSetCreateProcessNotifyRoutineEx2(callback=0x{:X}, remove={}): "
				"no process is created here", notify_routine, remove);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "KeQueryActiveGroupCount",
		[](vcpu&) -> std::uint16_t
		{
			THREAD_LOG_INFO("KeQueryActiveGroupCount() -> 1");
			return 1;
		});

	state.redirect(mod, "ExQueryTimerResolution",
		[](vcpu& cpu, const addr_t max_out, const addr_t min_out,
			const addr_t current_out) -> NTSTATUS
		{
			constexpr std::uint32_t resolution = 156250; 
			auto& space = *cpu.curr_addr_space();

			if (max_out)
				space.write_mem<std::uint32_t>(max_out, resolution);
			if (min_out)
				space.write_mem<std::uint32_t>(min_out, resolution);
			if (current_out)
				space.write_mem<std::uint32_t>(current_out, resolution);

			THREAD_LOG_INFO("ExQueryTimerResolution() -> {} (100 ns units)", resolution);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlFindLeastSignificantBit",
		[](vcpu&, const std::uint64_t value) -> std::uint32_t
		{
			const auto bit = value ? static_cast<std::uint32_t>(std::countr_zero(value)) : 0xFFu;
			THREAD_LOG_INFO("RtlFindLeastSignificantBit(0x{:X}) -> {}", value, bit);
			return bit;
		});

	state.redirect(mod, "RtlFindMostSignificantBit",
		[](vcpu&, const std::uint64_t value) -> std::uint32_t
		{
			const auto bit = value ? static_cast<std::uint32_t>(63 - std::countl_zero(value)) : 0xFFu;
			THREAD_LOG_INFO("RtlFindMostSignificantBit(0x{:X}) -> {}", value, bit);
			return bit;
		});

	state.redirect(mod, "IoWriteErrorLogEntry",
		[st](vcpu&, const addr_t entry)
		{
			THREAD_LOG_INFO("IoWriteErrorLogEntry(0x{:X}): nothing here keeps an error log", entry);
			st->pool.free(entry);
		});

	state.redirect(mod, "MmLockPagableImageSection",
		[](vcpu&, const addr_t section) -> addr_t
		{
			THREAD_LOG_INFO("MmLockPagableImageSection(0x{:X}) -> already resident", section);
			return section;
		});

	state.redirect(mod, "MmLockPagableDataSection",
		[](vcpu&, const addr_t section) -> addr_t
		{
			THREAD_LOG_INFO("MmLockPagableDataSection(0x{:X}) -> already resident", section);
			return section;
		});

	state.redirect(mod, "MmUnlockPagableImageSection",
		[](vcpu&, const addr_t handle)
		{
			THREAD_LOG_INFO("MmUnlockPagableImageSection(0x{:X})", handle);
		});

	state.redirect(mod, "SeReleaseSubjectContext",
		[](vcpu&, const addr_t context)
		{
			THREAD_LOG_INFO("SeReleaseSubjectContext(0x{:X})", context);
		});

	state.redirect(mod, "PoUnregisterPowerSettingCallback",
		[](vcpu&, const addr_t handle) -> NTSTATUS
		{
			THREAD_LOG_INFO("PoUnregisterPowerSettingCallback(0x{:X}) -> 0", handle);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "TmCurrentTransaction",
		[](vcpu&) -> addr_t
		{
			THREAD_LOG_INFO("TmCurrentTransaction() -> none");
			return 0;
		});

	state.redirect(mod, "IoGetActivityIdThread",
		[st](vcpu&) -> addr_t
		{
			const auto id = st->pool.allocate(16, pool_tag("Actv"), true);
			THREAD_LOG_INFO("IoGetActivityIdThread() -> 0x{:X} (all zero)", id);
			return id;
		});

	
	state.redirect(mod, "KeQueryGroupAffinity",
		[](vcpu& cpu, const std::uint16_t group_number) -> std::uint64_t
		{
			const auto mask = group_number == 0
				? affinity_mask(cpu.emu()->cpus().size()) : std::uint64_t{0};

			THREAD_LOG_INFO("KeQueryGroupAffinity(group={}) -> 0x{:X}", group_number, mask);
			return mask;
		});

	
	
	state.redirect(mod, "KeAllocateCalloutStack",
		[st](vcpu&, const addr_t thread) -> addr_t
		{
			const auto stack = st->pool.allocate(0x4000, pool_tag("Call"), true);
			THREAD_LOG_INFO("KeAllocateCalloutStack(thread=0x{:X}) -> 0x{:X}", thread, stack);
			return stack;
		});

	state.redirect(mod, "KeAllocateCalloutStackEx",
		[st](vcpu&, const addr_t thread, const addr_t reserved,
			const addr_t reserved2) -> addr_t
		{
			const auto stack = st->pool.allocate(0x4000, pool_tag("Call"), true);
			THREAD_LOG_INFO("KeAllocateCalloutStackEx(thread=0x{:X}, a1=0x{:X}, a2=0x{:X}) -> 0x{:X}",
				thread, reserved, reserved2, stack);
			return stack;
		});

	state.redirect(mod, "ExtEnvInitializeBitMap",
		[](vcpu&, emu_object<_RTL_BITMAP> header, const addr_t buffer,
			const std::uint32_t size_in_bits)
		{
			if (!header)
				return;

			_RTL_BITMAP bitmap{};
			bitmap.SizeOfBitMap = size_in_bits;
			bitmap.Buffer = reinterpret_cast<std::uint32_t*>(buffer);
			header.write(bitmap);

			THREAD_LOG_INFO("ExtEnvInitializeBitMap(header=0x{:X}, buffer=0x{:X}, {} bits)",
				header.address(), buffer, size_in_bits);
		});

	
	state.redirect(mod, "KeInitializeTriageDumpDataArray",
		[](vcpu& cpu, const addr_t array, const std::uint32_t size)
		{
			(void)size;
			if (!array)
				return;

			const std::vector<std::uint8_t> zeros(0x50, 0);
			cpu.curr_addr_space()->write_mem(array, zeros.data(), zeros.size());

			THREAD_LOG_INFO("KeInitializeTriageDumpDataArray(0x{:X})", array);
		});

	state.redirect(mod, "SeCaptureSubjectContext",
		[](vcpu&, emu_object<_SECURITY_SUBJECT_CONTEXT> context)
		{
			if (!context)
				return;

			_SECURITY_SUBJECT_CONTEXT ctx{};
			context.write(ctx);

			THREAD_LOG_INFO("SeCaptureSubjectContext(0x{:X}) -> empty context", context.address());
		});

	auto make_empty_descriptor = [st](vcpu& cpu) -> addr_t
	{
		auto& space = *cpu.curr_addr_space();
		const auto addr = st->pool.allocate(sizeof(_SECURITY_DESCRIPTOR),
			pool_tag("Se  "), true);

		if (!addr)
			return 0;

		_SECURITY_DESCRIPTOR sd{};
		sd.Revision = 1;
		sd.Control = 0x8000; 
		space.write_mem(addr, sd);

		return addr;
	};

	
	state.redirect(mod, "SeDeassignSecurity",
		[](vcpu&, const addr_t security_descriptor) -> NTSTATUS
		{
			THREAD_LOG_INFO("SeDeassignSecurity(0x{:X})", security_descriptor);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "SeAssignSecurity",
		[make_empty_descriptor](vcpu& cpu, const addr_t parent_descriptor,
			const addr_t explicit_descriptor, emu_object<addr_t> new_descriptor,
			const bool is_directory_object, const addr_t subject_context,
			const addr_t generic_mapping, const std::uint32_t pool_type,
			const std::uint32_t tag) -> NTSTATUS
		{
			if (!new_descriptor)
				return STATUS_INVALID_PARAMETER;

			const auto addr = make_empty_descriptor(cpu);

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			new_descriptor.write(addr);

			THREAD_LOG_WARN("SeAssignSecurity(parent=0x{:X}, explicit=0x{:X}): no security policy "
				"here, so the new descriptor at 0x{:X} carries no DACL",
				parent_descriptor, explicit_descriptor, addr);

			(void)is_directory_object; (void)subject_context; (void)generic_mapping;
			(void)pool_type; (void)tag;
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "SeConvertStringSecurityDescriptorToSecurityDescriptor",
		[make_empty_descriptor](vcpu& cpu, const addr_t sddl_address,
			const std::uint32_t revision, emu_object<addr_t> security_descriptor,
			emu_object<std::uint32_t> security_descriptor_size) -> NTSTATUS
		{
			if (!security_descriptor)
				return STATUS_INVALID_PARAMETER;

			std::u16string sddl_text;

			try
			{
				if (sddl_address)
					sddl_text = win::read_unicode_string(*cpu.curr_addr_space(),
						emu_object<_UNICODE_STRING>(*cpu.curr_addr_space(), sddl_address).read());
			}
			catch (const std::exception&)
			{
				THREAD_LOG_WARN("SeConvertStringSecurityDescriptorToSecurityDescriptor("
					"0x{:X}): the SDDL string is unreadable", sddl_address);
				return STATUS_INVALID_PARAMETER;
			}

			if (!sddl_address || sddl_text.empty())
			{
				THREAD_LOG_WARN("SeConvertStringSecurityDescriptorToSecurityDescriptor("
					"0x{:X}): empty or null SDDL string", sddl_address);
				return STATUS_INVALID_PARAMETER;
			}

			const auto addr = make_empty_descriptor(cpu);

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			security_descriptor.write(addr);

			if (security_descriptor_size)
				security_descriptor_size.write(sizeof(_SECURITY_DESCRIPTOR));

			THREAD_LOG_WARN("SeConvertStringSecurityDescriptorToSecurityDescriptor('{}', rev={}): "
				"SDDL is not parsed here, so the descriptor at 0x{:X} carries no DACL",
				narrow_wstring(sddl_text), revision, addr);

			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "EmClientQueryRuleState",
		[](vcpu&, const addr_t rule, const addr_t state, const addr_t a2,
			const addr_t a3) -> NTSTATUS
		{
			THREAD_LOG_INFO("EmClientQueryRuleState(rule=0x{:X}, state=0x{:X}, a2=0x{:X}, a3=0x{:X}): "
				"no rule", rule, state, a2, a3);
			return STATUS_SUCCESS;
		});

	state.redirect_ntzw(mod, "LoadDriver",
		[st](vcpu& cpu, emu_object<_UNICODE_STRING> service_name) -> NTSTATUS
		{
			if (!service_name)
				return STATUS_INVALID_PARAMETER;

			std::u16string raw_path;

			try
			{
				raw_path = win::read_unicode_string(service_name);
			}
			catch (const std::exception&)
			{
				THREAD_LOG_WARN("ZwLoadDriver(0x{:X}): the service name is unreadable",
					service_name.address());
				return STATUS_INVALID_PARAMETER;
			}

			const auto path = win_registry::normalize_path(raw_path);
			constexpr std::string_view services_prefix =
				"system/currentcontrolset/services/";

			if (!path.starts_with(services_prefix) || path.size() == services_prefix.size())
			{
				THREAD_LOG_WARN("ZwLoadDriver('{}'): not a service key under {}",
					narrow_wstring(raw_path), services_prefix);
				return STATUS_OBJECT_NAME_NOT_FOUND;
			}

			const auto service = path.substr(services_prefix.size());

			if (service.find('/') != std::string_view::npos)
			{
				THREAD_LOG_WARN("ZwLoadDriver('{}'): subkeys are not drivers",
					narrow_wstring(raw_path));
				return STATUS_OBJECT_NAME_NOT_FOUND;
			}

			auto& proc = *st->sys_proc;
			auto image_name = service + ".sys";

			if (const auto key = st->reg.open_key(path))
			{
				if (const auto value = key->query_value("ImagePath");
					value && value->type == registry_type::sz && !value->data.empty())
				{
					const std::u16string text(
						reinterpret_cast<const char16_t*>(value->data.data()),
						value->data.size() / sizeof(char16_t));
					const auto text_path = narrow_wstring(text);
					const auto slash = text_path.find_last_of("\\/");
					if (slash != std::string::npos && slash + 1 < text_path.size())
						image_name = text_path.substr(slash + 1);
				}
			}

			if (auto existing = proc.find_module(image_name))
			{
				THREAD_LOG_INFO("ZwLoadDriver('{}'): {} is already loaded at 0x{:X}",
					narrow_wstring(raw_path), existing->name, existing->addr);
				return STATUS_SUCCESS;
			}

			const auto file = proc.open_system_image(image_name);

			if (!file)
			{
				THREAD_LOG_WARN("ZwLoadDriver('{}'): {} is not in the guest filesystem",
					narrow_wstring(raw_path), image_name);
				return STATUS_OBJECT_NAME_NOT_FOUND;
			}

			const auto driver = krnl::map_img(proc, image_name, file->data(), true);

			if (!driver)
				return STATUS_INSUFFICIENT_RESOURCES;

			const auto args = st->create_driver(*driver, widen_string(service));
			const std::uint64_t entry_args[] = {
				args.driver_object.address(), args.registry_path.address() };
			const auto status = static_cast<NTSTATUS>(
				st->calls.call(cpu, driver->entry_point, entry_args));

			THREAD_LOG_INFO("ZwLoadDriver('{}'): ran {}!DriverEntry -> 0x{:X}",
				narrow_wstring(raw_path), driver->name, status);

			return status;
		});

	state.redirect(mod, "ZwUnloadDriver",
		[st](vcpu& cpu, emu_object<_UNICODE_STRING> service_name) -> NTSTATUS
		{
			const auto name = narrow_wstring(win::read_unicode_string(service_name));

			
			
			THREAD_LOG_INFO("ZwUnloadDriver('{}'): nothing is unloaded here", name);
			(void)cpu; (void)st;
			return STATUS_SUCCESS;
		});

	
	
	state.redirect(mod, "AlpcInitializeMessageAttribute",
		[](vcpu&, const std::uint32_t attribute_flags,
			const addr_t message_attributes, const std::uint64_t buffer_size,
			const addr_t required_size) -> NTSTATUS
		{
			THREAD_LOG_INFO("AlpcInitializeMessageAttribute(flags=0x{:X}, attrs=0x{:X}, buffer={}, "
				"required=0x{:X}) -> success",
				attribute_flags, message_attributes, buffer_size, required_size);
			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "EtwActivityIdControl",
		[](vcpu&, const std::uint32_t control_code, emu_object<_GUID> activity_id) -> NTSTATUS
		{
			if (activity_id && control_code == 1)
			{
				_GUID empty{};
				activity_id.write(empty);
			}

			THREAD_LOG_INFO("EtwActivityIdControl(code={}, guid=0x{:X})",
				control_code, activity_id.address());
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PsTlsAlloc",
		[]() -> std::uint32_t
		{
			static std::atomic<std::uint32_t> next_slot{ 0 };
			const auto slot = next_slot.fetch_add(1);

			THREAD_LOG_INFO("PsTlsAlloc() -> {}", slot);
			return slot;
		});

	state.redirect(mod, "PsTlsGetValue",
		[](vcpu&, const std::uint32_t slot) -> std::uint64_t
		{
			static std::mutex tls_mutex;
			static std::map<std::pair<std::uint32_t, std::uint32_t>, std::uint64_t> tls;
			std::scoped_lock lock(tls_mutex);

			const auto it = tls.find({ log_thread_id(), slot });
			const auto value = it != tls.end() ? it->second : 0;

			THREAD_LOG_INFO("PsTlsGetValue(slot={}) -> 0x{:X}", slot, value);
			return value;
		});

	state.redirect(mod, "PsTlsSetValue",
		[](vcpu&, const std::uint32_t slot, const std::uint64_t value) -> bool
		{
			static std::mutex tls_mutex;
			static std::map<std::pair<std::uint32_t, std::uint32_t>, std::uint64_t> tls;
			std::scoped_lock lock(tls_mutex);

			tls[{ log_thread_id(), slot }] = value;

			THREAD_LOG_INFO("PsTlsSetValue(slot={}, 0x{:X}) -> true", slot, value);
			return true;
		});

	state.redirect(mod, "KeInitializeAffinityEx2",
		[](vcpu& cpu, emu_object<_KAFFINITY_EX> affinity, const std::uint16_t size)
		{
			if (!affinity)
				return;

			auto& space = *cpu.curr_addr_space();
			const auto at = affinity.address();
			space.write_mem<std::uint16_t>(at + 0, 0);
			space.write_mem<std::uint16_t>(at + 2, size ? size : 1);
			space.write_mem<std::uint32_t>(at + 4, 0);
			space.write_mem<std::uint64_t>(at + 8, 0);

			THREAD_LOG_INFO("KeInitializeAffinityEx2(0x{:X}, size={})", at, size);
		});

	state.redirect(mod, "KeQueryActiveProcessorAffinity2",
		[](vcpu& cpu, emu_object<_KAFFINITY_EX> affinity, const std::uint16_t size)
		{
			if (!affinity)
				return;

			const auto count = cpu.emu()->cpus().size();
			const auto mask = affinity_mask(count);
			auto& space = *cpu.curr_addr_space();
			const auto at = affinity.address();
			space.write_mem<std::uint16_t>(at + 0, static_cast<std::uint16_t>(count));
			space.write_mem<std::uint16_t>(at + 2, 1);
			space.write_mem<std::uint32_t>(at + 4, 0);
			space.write_mem<std::uint64_t>(at + 8, mask);

			THREAD_LOG_INFO("KeQueryActiveProcessorAffinity2(0x{:X}, size={}) -> {}",
				at, size, mask);
		});

	state.redirect(mod, "IoWithinStackLimits",
		[](vcpu&, const addr_t limit, const std::uint64_t size) -> std::uint8_t
		{
			THREAD_LOG_INFO("IoWithinStackLimits(limit=0x{:X}, size={}) -> false", limit, size);
			return 0;
		});

	state.redirect(mod, "RtlInitializeRangeList",
		[](vcpu& cpu, emu_object<_RTL_RANGE_LIST> range_list)
		{
			if (!range_list)
				return;

			auto& space = *cpu.curr_addr_space();
			const auto at = range_list.address();
			space.write_mem<std::uint64_t>(at + 0, at);
			space.write_mem<std::uint64_t>(at + 8, at);
			space.write_mem<std::uint32_t>(at + 16, 0);
			space.write_mem<std::uint32_t>(at + 20, 0);
			space.write_mem<std::uint32_t>(at + 24, 0);

			THREAD_LOG_INFO("RtlInitializeRangeList(0x{:X})", at);
		});

	state.redirect(mod, "RtlAddRange",
		[](vcpu&, const addr_t range_list, const std::uint64_t start, const std::uint64_t end,
			const std::uint8_t attributes, const std::uint32_t flags) -> NTSTATUS
		{
			THREAD_LOG_INFO("RtlAddRange(list=0x{:X}, start=0x{:X}, end=0x{:X}, attributes=0x{:X}, "
				"flags=0x{:X}): accepted, and nothing here walks the range list",
				range_list, start, end, attributes, flags);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "WmiTraceMessage",
		[](vcpu&, const std::uint64_t logger, const std::uint32_t flags,
			const addr_t guid, const std::uint16_t number) -> NTSTATUS
		{
			THREAD_LOG_INFO("WmiTraceMessage(logger=0x{:X}, flags=0x{:X}, guid=0x{:X}, "
				"number={}): no trace session collects messages", logger, flags, guid, number);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PcwUnregister",
		[](vcpu&, const addr_t registration)
		{
			THREAD_LOG_INFO("PcwUnregister(registration=0x{:X}): nothing here keeps the "
				"registration", registration);
		});

	state.redirect(mod, "KeSweepLocalCaches", [](vcpu&)
	{
		THREAD_LOG_INFO("KeSweepLocalCaches(): nothing here caches anything");
	});

	state.redirect(mod, "WheaConfigureErrorSource",
		[](vcpu&, const std::uint32_t source_type, const addr_t configuration) -> NTSTATUS
		{
			THREAD_LOG_INFO("WheaConfigureErrorSource(type={}, config=0x{:X}): no hardware "
				"error source here", source_type, configuration);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "WheaLogInternalEvent",
		[](vcpu&, const addr_t error_record, const std::uint32_t flags)
		{
			THREAD_LOG_INFO("WheaLogInternalEvent(record=0x{:X}, flags=0x{:X}): no hardware "
				"error source here", error_record, flags);
		});

	state.redirect_ntzw(mod, "UpdateWnfStateData",
		[](vcpu&, const addr_t state_name, const addr_t buffer, const std::uint32_t length,
			const addr_t type_id, const addr_t scope, const std::uint32_t matching_change_stamp)
			-> NTSTATUS
		{
			THREAD_LOG_INFO("NtUpdateWnfStateData(name=0x{:X}, buffer=0x{:X}/{}, type=0x{:X}, "
				"scope=0x{:X}, stamp={}): nothing here publishes a state name",
				state_name, buffer, length, type_id, scope, matching_change_stamp);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PsGetProcessServerSilo",
		[](vcpu&, emu_object<_EPROCESS> process) -> addr_t
		{
			THREAD_LOG_INFO("PsGetProcessServerSilo(0x{:X}) -> 0 (no silo)", process.address());
			return 0;
		});

	state.redirect(mod, "PsAttachSiloToCurrentThread",
		[](vcpu&, const addr_t silo) -> addr_t
		{
			THREAD_LOG_INFO("PsAttachSiloToCurrentThread(0x{:X}) -> 0 (no previous silo)", silo);
			return 0;
		});

	state.redirect(mod, "PsDetachSiloFromCurrentThread",
		[](vcpu&, const addr_t previous_silo)
		{
			THREAD_LOG_INFO("PsDetachSiloFromCurrentThread(0x{:X})", previous_silo);
		});

	state.redirect(mod, "PoRegisterForEffectivePowerModeNotifications",
		[st](vcpu& cpu, const std::uint32_t version, const addr_t callback,
			const addr_t context, const std::uint32_t flags,
			emu_object<addr_t> registration_handle) -> NTSTATUS
		{
			const auto handle = st->pool.allocate(0x40, pool_tag("PoEf"), true);

			if (registration_handle)
				registration_handle.write(handle);

			THREAD_LOG_INFO("PoRegisterForEffectivePowerModeNotifications(version={}, callback=0x{:X}, "
				"context=0x{:X}, flags=0x{:X}) -> handle=0x{:X}: no power mode changes "
				"happen here", version, callback, context, flags, handle);
			(void)cpu;
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoReportRootDevice",
		[](vcpu&, const addr_t device_object) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoReportRootDevice(device=0x{:X}): no root bus here", device_object);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "KseQueryDeviceFlags",
		[](vcpu&, const addr_t device_id, const addr_t instance_id,
			const addr_t property_key, emu_object<std::uint32_t> flags) -> NTSTATUS
		{
			if (flags)
				flags.write(0);

			THREAD_LOG_INFO("KseQueryDeviceFlags(device=0x{:X}, instance=0x{:X}, key=0x{:X}) -> 0",
				device_id, instance_id, property_key);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PoCreatePowerRequest",
		[st](vcpu&, emu_object<addr_t> power_request, const addr_t device_object,
			const addr_t context) -> NTSTATUS
		{
			const auto handle = st->pool.allocate(0x40, pool_tag("PoRq"), true);

			if (power_request)
				power_request.write(handle);

			THREAD_LOG_INFO("PoCreatePowerRequest(device=0x{:X}, context=0x{:X}) -> 0x{:X}: no power "
				"manager here", device_object, context, handle);
			return handle ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
		});

	state.redirect(mod, "KeQueryNodeMaximumProcessorCount",
		[](vcpu& cpu, const std::uint16_t node) -> std::uint32_t
		{
			const auto count = static_cast<std::uint32_t>(cpu.emu()->cpus().size());
			THREAD_LOG_INFO("KeQueryNodeMaximumProcessorCount(node={}) -> {}", node, count);
			return count;
		});

	state.redirect(mod, "KeQueryNodeActiveAffinity2",
		[](vcpu&, const std::uint16_t node, const addr_t affinity, const std::uint16_t group_count,
			const addr_t count_out) -> NTSTATUS
		{
			THREAD_LOG_INFO("KeQueryNodeActiveAffinity2(node={}, affinity=0x{:X}, groups={}, "
				"count=0x{:X}): nothing here reports NUMA nodes", node, affinity,
				group_count, count_out);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "VfIsVerificationEnabled",
		[](vcpu&, const std::uint32_t level, const std::uint32_t flags) -> std::uint8_t
		{
			THREAD_LOG_INFO("VfIsVerificationEnabled(level={}, flags=0x{:X}) -> false",
				level, flags);
			return 0;
		});

	state.redirect(mod, "VslGetSecurePciEnabled", [](vcpu&) -> std::uint8_t
	{
		THREAD_LOG_INFO("VslGetSecurePciEnabled() -> false");
		return 0;
	});

	state.redirect(mod, "KeQueryMaximumGroupCount", [](vcpu&) -> std::uint16_t
	{
		THREAD_LOG_INFO("KeQueryMaximumGroupCount() -> 1");
		return 1;
	});

	state.redirect(mod, "KeRegisterBugCheckCallback",
		[](vcpu&, const addr_t callback_record) -> bool
		{
			THREAD_LOG_INFO("KeRegisterBugCheckCallback(record=0x{:X}) -> true: no bug check "
				"happens here", callback_record);
			return true;
		});

	state.redirect(mod, "SeLockSubjectContext",
		[](vcpu&, const addr_t context)
		{
			THREAD_LOG_INFO("SeLockSubjectContext(0x{:X})", context);
		});

	state.redirect(mod, "SeUnlockSubjectContext",
		[](vcpu&, const addr_t context)
		{
			THREAD_LOG_INFO("SeUnlockSubjectContext(0x{:X})", context);
		});

	state.redirect(mod, "SeCaptureSubjectContextEx",
		[](vcpu&, const addr_t thread, const addr_t process,
			emu_object<_SECURITY_SUBJECT_CONTEXT> context)
		{
			if (context)
				context.write(_SECURITY_SUBJECT_CONTEXT{});

			THREAD_LOG_INFO("SeCaptureSubjectContextEx(thread=0x{:X}, process=0x{:X}, "
				"context=0x{:X}) -> empty context", thread, process, context.address());
		});

	state.redirect(mod, "ext_ms_win_ntos_tm_l1_1_0_TmThawTransactions",
		[](vcpu&) -> NTSTATUS
		{
			THREAD_LOG_INFO("TmThawTransactions() -> 0: no transaction manager here");
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoGetRelatedDeviceObject",
		[](vcpu& cpu, const addr_t file_object) -> addr_t
		{
			if (!file_object)
				return 0;

			auto& space = *cpu.curr_addr_space();
			const auto device = space.read_mem<addr_t>(file_object
				+ offsetof(_FILE_OBJECT, DeviceObject));

			THREAD_LOG_INFO("IoGetRelatedDeviceObject(file=0x{:X}) -> 0x{:X}",
				file_object, device);
			return device;
		});

	state.redirect(mod, "IoInitializeTimer",
		[](vcpu&, const addr_t device_object, const addr_t timer_routine,
			const addr_t timer_context) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoInitializeTimer(device=0x{:X}, routine=0x{:X}, context=0x{:X}): "
				"nothing here walks a timer list", device_object, timer_routine, timer_context);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoStartTimer",
		[](vcpu&, const addr_t device_object)
		{
			THREAD_LOG_INFO("IoStartTimer(device=0x{:X}): nothing here walks a timer list",
				device_object);
		});

	state.redirect(mod, "IoSetStartIoAttributes",
		[](vcpu&, const addr_t device_object, const std::uint8_t deferred,
			const std::uint8_t non_cancelable)
		{
			THREAD_LOG_INFO("IoSetStartIoAttributes(device=0x{:X}, deferred={}, non_cancelable={})",
				device_object, deferred, non_cancelable);
		});

	state.redirect(mod, "IoAcquireCancelSpinLock",
		[](vcpu&, emu_object<std::uint8_t> old_irql)
		{
			if (old_irql)
				old_irql.write(0);

			THREAD_LOG_INFO("IoAcquireCancelSpinLock(0x{:X}) -> old irql 0", old_irql.address());
		});

	state.redirect(mod, "IoReleaseCancelSpinLock",
		[](vcpu&, const std::uint8_t new_irql)
		{
			THREAD_LOG_INFO("IoReleaseCancelSpinLock(irql={})", new_irql);
		});

	state.redirect(mod, "IoCreateController",
		[st](vcpu&, const std::uint32_t device_extension_size) -> addr_t
		{
			const auto size = std::max<std::uint32_t>(device_extension_size + 0x40, 0x40);
			const auto addr = st->pool.allocate(size, pool_tag("Ctlr"), true);

			THREAD_LOG_INFO("IoCreateController(extension={}) -> 0x{:X}: no controller here",
				device_extension_size, addr);
			return addr;
		});

	state.redirect(mod, "IoCreateSymbolicLink2",
		[st](vcpu& cpu, emu_object<_UNICODE_STRING> symbolic_link_name,
			const addr_t parameters) -> NTSTATUS
		{
			if (!symbolic_link_name || !parameters)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			const auto flags = space.read_mem<std::uint32_t>(parameters);

			if (flags & ~1u)
				return STATUS_INVALID_PARAMETER;

			const emu_object<_UNICODE_STRING> device_name(space, parameters + 8);
			const auto link = narrow_wstring(win::read_unicode_string(symbolic_link_name));
			const auto target = narrow_wstring(win::read_unicode_string(device_name));

			st->register_device_link(link, target);

			THREAD_LOG_INFO("IoCreateSymbolicLink2('{}' -> '{}', flags=0x{:X})",
				link, target, flags);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoGetBootDiskInformationLite",
		[](vcpu&, const addr_t information, const std::uint32_t length) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoGetBootDiskInformationLite(0x{:X}/{}) -> no boot disk here",
				information, length);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "FsRtlAreVolumeStartupApplicationsComplete",
		[](vcpu&) -> bool
		{
			THREAD_LOG_INFO("FsRtlAreVolumeStartupApplicationsComplete() -> true");
			return true;
		});

	state.redirect(mod, "CmGetCallbackVersion",
		[](vcpu&, emu_object<std::uint32_t> major, emu_object<std::uint32_t> minor)
		{
			if (major)
				major.write(1);

			if (minor)
				minor.write(1);

			THREAD_LOG_INFO("CmGetCallbackVersion() -> 1.1");
		});

	state.redirect(mod, "ExUnregisterExtension",
		[](vcpu&, const addr_t extension)
		{
			THREAD_LOG_INFO("ExUnregisterExtension(0x{:X})", extension);
		});

	state.redirect(mod, "ExCancelTimer",
		[](vcpu&, const addr_t timer, const addr_t wait_block) -> bool
		{
			THREAD_LOG_INFO("ExCancelTimer(timer=0x{:X}, wait=0x{:X}): nothing here walks a "
				"timer list", timer, wait_block);
			return false;
		});

	state.redirect(mod, "KeAddTriageDumpDataBlock",
		[](vcpu&, const addr_t array, const addr_t address, const std::uint32_t length)
			-> NTSTATUS
		{
			THREAD_LOG_INFO("KeAddTriageDumpDataBlock(array=0x{:X}, address=0x{:X}/{})",
				array, address, length);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "PoDeletePowerRequest",
		[st](vcpu&, const addr_t power_request)
		{
			THREAD_LOG_INFO("PoDeletePowerRequest(0x{:X})", power_request);
			st->pool.free(power_request);
		});

	state.redirect(mod, "PoEnergyEstimationEnabled", [](vcpu&) -> std::uint8_t
	{
		THREAD_LOG_INFO("PoEnergyEstimationEnabled() -> false");
		return 0;
	});

	state.redirect(mod, "MmIsDriverSuspectForVerifier",
		[](vcpu&, const addr_t driver) -> bool
		{
			THREAD_LOG_INFO("MmIsDriverSuspectForVerifier(0x{:X}) -> false", driver);
			return false;
		});

	state.redirect(mod, "MmProtectDriverSection",
		[](vcpu&, const addr_t driver_section, const std::uint32_t protection,
			const std::uint32_t flags) -> NTSTATUS
		{
			THREAD_LOG_INFO("MmProtectDriverSection(section=0x{:X}, prot=0x{:X}, flags=0x{:X}): "
				"accepted", driver_section, protection, flags);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "MmGetPhysicalMemoryRangesEx",
		[](vcpu&, const std::uint32_t flags) -> addr_t
		{
			THREAD_LOG_INFO("MmGetPhysicalMemoryRangesEx(flags=0x{:X}) -> no range list", flags);
			return 0;
		});

	state.redirect(mod, "MmCreateMdl",
		[st](vcpu& cpu, const addr_t old_mdl, const addr_t base_address,
			const std::uint64_t length) -> addr_t
		{
			if (!base_address || !length)
				return 0;

			const auto pages = mdl_page_count(base_address, length);
			const auto bytes = sizeof(mdl_t) + pages * sizeof(addr_t);
			const auto list = st->pool.allocate(bytes, pool_tag("Mdl "), true);

			if (!list)
				return 0;

			auto& space = *cpu.curr_addr_space();
			mdl_t m{};
			m.size = static_cast<std::int16_t>(bytes);
			m.start_va = mdl_page_base(base_address);
			m.byte_count = static_cast<std::uint32_t>(length);
			m.byte_offset = static_cast<std::uint32_t>(mdl_page_offset(base_address));

			space.write_mem(list, m);

			for (std::size_t i = 0; i < pages; ++i)
			{
				const auto va = mdl_page_base(base_address) + i * mdl_page_size;
				const auto pa = space.mmu_->virt_to_phys(space, va);

				space.write_mem<addr_t>(list + sizeof(mdl_t) + i * sizeof(addr_t),
					pa.value_or(0) / mdl_page_size);
			}

			THREAD_LOG_INFO("MmCreateMdl(old=0x{:X}, base=0x{:X}, {} bytes) -> 0x{:X} ({} page(s))",
				old_mdl, base_address, length, list, pages);
			return list;
		});

	state.redirect(mod, "SeConvertStringSidToSid",
		[st](vcpu& cpu, const addr_t string_sid, emu_object<addr_t> sid_out) -> bool
		{
			if (!string_sid || !sid_out)
				return false;

			auto& space = *cpu.curr_addr_space();
			std::u16string text;

			
			if (space.read_mem<char16_t>(string_sid) == u'S')
			{
				text = guest::read_wstring(space, string_sid);
			}
			else
			{
				_UNICODE_STRING raw{};
				space.read_mem(string_sid, &raw, sizeof(raw));
				if (raw.Length && raw.Buffer)
				{
					text.resize(raw.Length / sizeof(char16_t));
					space.read_mem(guest_va(raw.Buffer), text.data(), raw.Length);
				}
			}

			const auto ascii = narrow_wstring(text);
			const auto head = ascii.find("S-");

			if (head == std::string::npos)
			{
				THREAD_LOG_WARN("SeConvertStringSidToSid('{}'): not a SID", ascii);
				return false;
			}

			std::vector<std::uint32_t> parts;
			std::string rest = ascii.substr(head + 2);
			std::size_t at = 0;

			while (at <= rest.size())
			{
				const auto dash = rest.find('-', at);
				const auto token = rest.substr(at, dash == std::string::npos
					? std::string::npos : dash - at);
				if (token.empty())
					break;

				std::uint64_t value = 0;
				try { value = std::stoull(token); } catch (...) { return false; }
				parts.push_back(static_cast<std::uint32_t>(value));

				if (dash == std::string::npos)
					break;
				at = dash + 1;
			}

			if (parts.size() < 2)
				return false;

			const auto revision = parts[0] & 0xFF;
			const std::uint64_t authority = parts[1];
			const auto count = static_cast<std::uint8_t>(parts.size() - 2);
			const auto bytes = 8 + 4 * count;
			const auto sid = st->pool.allocate(bytes, pool_tag("Sid "), true);

			if (!sid)
				return false;

			std::vector<std::uint8_t> data(bytes, 0);
			data[0] = static_cast<std::uint8_t>(revision);
			data[1] = count;
			data[2] = static_cast<std::uint8_t>((authority >> 40) & 0xFF);
			data[3] = static_cast<std::uint8_t>((authority >> 32) & 0xFF);
			data[4] = static_cast<std::uint8_t>((authority >> 24) & 0xFF);
			data[5] = static_cast<std::uint8_t>((authority >> 16) & 0xFF);
			data[6] = static_cast<std::uint8_t>((authority >> 8) & 0xFF);
			data[7] = static_cast<std::uint8_t>(authority & 0xFF);

			for (std::size_t i = 0; i < count; ++i)
			{
				const auto value = parts[i + 2];
				for (std::size_t b = 0; b < 4; ++b)
					data[8 + i * 4 + b] = static_cast<std::uint8_t>((value >> (b * 8)) & 0xFF);
			}

			space.write_mem(sid, data.data(), data.size());
			sid_out.write(sid);

			THREAD_LOG_INFO("SeConvertStringSidToSid('{}') -> 0x{:X} ({} byte(s))",
				ascii, sid, bytes);
			return true;
		});

	state.redirect_ntzw(mod, "AlpcSetInformation",
		[](vcpu&, const std::uint64_t port_handle, const std::uint32_t class_,
			const addr_t buffer, const std::uint32_t length) -> NTSTATUS
		{
			THREAD_LOG_INFO("NtAlpcSetInformation(handle=0x{:X}, class={}, buffer=0x{:X}/{})",
				port_handle, class_, buffer, length);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "SeRegisterLogonSessionTerminatedRoutineEx",
		[](vcpu&, const addr_t routine, const addr_t flags) -> NTSTATUS
		{
			THREAD_LOG_INFO("SeRegisterLogonSessionTerminatedRoutineEx(0x{:X}, 0x{:X})",
				routine, flags);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "SeUnregisterLogonSessionTerminatedRoutineEx",
		[](vcpu&, const addr_t routine) -> NTSTATUS
		{
			THREAD_LOG_INFO("SeUnregisterLogonSessionTerminatedRoutineEx(0x{:X})", routine);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "SeReportSecurityEventWithSubCategory",
		[](vcpu&, const addr_t a0, const addr_t a1, const addr_t a2,
			const addr_t a3, const addr_t a4, const addr_t a5) -> NTSTATUS
		{
			THREAD_LOG_INFO("SeReportSecurityEventWithSubCategory({}, 0x{:X}, 0x{:X}, 0x{:X}, "
				"0x{:X}, 0x{:X}): nothing here keeps an audit log",
				a0, a1, a2, a3, a4, a5);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "EmProviderRegister",
		[](vcpu&, const addr_t provider, const addr_t callback, const std::uint8_t add)
			-> NTSTATUS
		{
			THREAD_LOG_INFO("EmProviderRegister(provider=0x{:X}, callback=0x{:X}, add={})",
				provider, callback, add);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "HalGetInterruptTargetInformation",
		[](vcpu&, const std::uint32_t flags, const std::uint32_t a1,
			const addr_t out, const std::uint32_t size) -> NTSTATUS
		{
			THREAD_LOG_INFO("HalGetInterruptTargetInformation(flags=0x{:X}, a1=0x{:X}, "
				"out=0x{:X}/{}) -> nothing here", flags, a1, out, size);
			return STATUS_NOT_SUPPORTED;
		});

	state.redirect(mod, "xHalQuerySystemInformation",
		[](vcpu&, const std::uint32_t class_, const std::uint32_t length,
			const addr_t buffer, const addr_t return_length) -> NTSTATUS
		{
			THREAD_LOG_INFO("xHalQuerySystemInformation(class={}, buffer=0x{:X}/{}, return=0x{:X}): "
				"no HAL data here", class_, buffer, length, return_length);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "EtwEventEnabled",
		[](vcpu&, const addr_t registration, const addr_t event_descriptor) -> std::uint8_t
		{
			THREAD_LOG_INFO("EtwEventEnabled(reg=0x{:X}, descriptor=0x{:X}) -> false: nothing "
				"here collects trace events", registration, event_descriptor);
			return 0;
		});

	state.redirect(mod, "CcRegisterExternalCache",
		[](vcpu&, const addr_t external_cache, const addr_t lazy_writer,
			const addr_t a2) -> NTSTATUS
		{
			THREAD_LOG_INFO("CcRegisterExternalCache(cache=0x{:X}, lazy_writer=0x{:X}, "
				"0x{:X})", external_cache, lazy_writer, a2);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "CcRegisterExternalCacheEx",
		[](vcpu&, const addr_t external_cache, const addr_t lazy_writer,
			const addr_t a2, const addr_t a3) -> NTSTATUS
		{
			THREAD_LOG_INFO("CcRegisterExternalCacheEx(cache=0x{:X}, lazy_writer=0x{:X}, "
				"0x{:X}, 0x{:X})", external_cache, lazy_writer, a2, a3);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlIsFeatureEnabledForEnterprise",
		[](vcpu&, const std::uint32_t feature_id) -> std::uint8_t
		{
			THREAD_LOG_INFO("RtlIsFeatureEnabledForEnterprise({}) -> false", feature_id);
			return 0;
		});

	state.redirect(mod, "EtwEnableTrace",
		[](vcpu&, const addr_t trace_handle, const std::uint8_t enable,
			const std::uint32_t a2, const std::uint32_t a3,
			const std::uint32_t a4, const std::uint32_t a5) -> NTSTATUS
		{
			THREAD_LOG_INFO("EtwEnableTrace(handle=0x{:X}, enable={}, 0x{:X}, 0x{:X}, 0x{:X}, "
				"0x{:X}): nothing here collects trace events",
				trace_handle, enable, a2, a3, a4, a5);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlIsApiSetImplemented",
		[](vcpu& cpu, const addr_t api_set_name) -> bool
		{
			const auto name = api_set_name
				? guest::read_string(*cpu.curr_addr_space(), api_set_name)
				: std::string{};
			const bool implemented = name.starts_with("api-ms-") || name.starts_with("ext-ms-")
				|| name.starts_with("onecore");

			THREAD_LOG_INFO("RtlIsApiSetImplemented('{}') -> {}", name, implemented);
			return implemented;
		});

	state.redirect(mod, "RtlAbsoluteToSelfRelativeSD",
		[](vcpu& cpu, const addr_t absolute, const addr_t self_relative,
			emu_object<std::uint32_t> length) -> NTSTATUS
		{
			constexpr std::uint32_t self_relative_size = 0x40;

			if (!absolute || !length)
				return STATUS_INVALID_PARAMETER;

			const auto room = length.read();
			auto& space = *cpu.curr_addr_space();

			length.write(self_relative_size);

			if (!self_relative || room < self_relative_size)
			{
				THREAD_LOG_INFO("RtlAbsoluteToSelfRelativeSD(0x{:X}, 0x{:X}/{}) -> buffer too small, "
					"needs {}", absolute, self_relative, room, self_relative_size);
				return 0xC0000023;
			}

			std::vector<std::uint8_t> out(self_relative_size, 0);
			out[0] = 1;
			out[2] = 0;
			out[3] = 0x80;
			out[4] = 0x00;
			out[5] = 0x01;
			space.write_mem(self_relative, out.data(), out.size());

			THREAD_LOG_INFO("RtlAbsoluteToSelfRelativeSD(0x{:X}, 0x{:X}/{}) -> empty self-relative "
				"descriptor", absolute, self_relative, room);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "IoAllocateIrp",
		[st](vcpu& cpu, const std::int8_t stack_size, const std::uint8_t charge_quota)
			-> addr_t
		{
			auto count = static_cast<int>(stack_size);
			if (count < 1)
				count = 1;
			if (count > 32)
				count = 32;

			const auto bytes = sizeof(_IRP) + count * sizeof(_IO_STACK_LOCATION);
			const auto irp = st->pool.allocate(bytes, irp_pool_tag, true);

			if (!irp)
				return 0;

			auto& space = *cpu.curr_addr_space();
			const auto ptr = [](const addr_t a)
			{
				return reinterpret_cast<void*>(static_cast<std::uintptr_t>(a));
			};

			_IRP body{};
			body.Type = io_type_irp;
			body.Size = static_cast<unsigned short>(bytes);
			body.StackCount = static_cast<char>(count);
			body.CurrentLocation = static_cast<char>(count);
			body.RequestorMode = static_cast<char>(KernelMode);
			body.Tail.Overlay.CurrentStackLocation = reinterpret_cast<_IO_STACK_LOCATION*>(
				ptr(irp + sizeof(_IRP) + (count - 1) * sizeof(_IO_STACK_LOCATION)));

			space.write_mem(irp, &body, sizeof(body));

			THREAD_LOG_INFO("IoAllocateIrp(stack_size={}, charge_quota={}) -> 0x{:X} ({} byte(s))",
				stack_size, charge_quota, irp, bytes);
			return irp;
		});

	state.redirect(mod, "IoAllocateIrpEx",
		[st](vcpu& cpu, const addr_t device_object, const std::int8_t stack_size,
			const std::uint8_t charge_quota) -> addr_t
		{
			auto count = static_cast<int>(stack_size);
			if (count < 1)
				count = 1;
			if (count > 32)
				count = 32;

			const auto bytes = sizeof(_IRP) + count * sizeof(_IO_STACK_LOCATION);
			const auto irp = st->pool.allocate(bytes, irp_pool_tag, true);

			if (!irp)
				return 0;

			auto& space = *cpu.curr_addr_space();
			const auto ptr = [](const addr_t a)
			{
				return reinterpret_cast<void*>(static_cast<std::uintptr_t>(a));
			};

			_IRP body{};
			body.Type = io_type_irp;
			body.Size = static_cast<unsigned short>(bytes);
			body.StackCount = static_cast<char>(count);
			body.CurrentLocation = static_cast<char>(count);
			body.RequestorMode = static_cast<char>(KernelMode);
			body.Tail.Overlay.CurrentStackLocation = reinterpret_cast<_IO_STACK_LOCATION*>(
				ptr(irp + sizeof(_IRP) + (count - 1) * sizeof(_IO_STACK_LOCATION)));

			space.write_mem(irp, &body, sizeof(body));

			THREAD_LOG_INFO("IoAllocateIrpEx(device=0x{:X}, stack_size={}, charge_quota={}) -> "
				"0x{:X} ({} byte(s))", device_object, stack_size, charge_quota, irp, bytes);
			return irp;
		});

	state.redirect(mod, "RtlUpcaseUnicodeToOemN",
		[](vcpu& cpu, const addr_t destination, const std::uint32_t dest_size,
			emu_object<std::uint32_t> dest_length, const addr_t source,
			const std::uint32_t source_length) -> NTSTATUS
		{
			if (!destination || !source)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			const auto bytes = std::min<std::uint32_t>(source_length, 0x10000u);
			std::vector<char16_t> wide(bytes / 2, 0);

			if (!wide.empty())
				space.read_mem(source, wide.data(), wide.size() * sizeof(char16_t));

			std::string oem;
			oem.reserve(wide.size());

			for (const auto ch : wide)
			{
				if (ch >= 0x80)
				{
					oem.push_back('?');
					continue;
				}

				auto c = static_cast<char>(ch);
				if (c >= 'a' && c <= 'z')
					c = static_cast<char>(c - 'a' + 'A');
				oem.push_back(c);
			}

			const auto written = std::min<std::size_t>(oem.size(), dest_size);

			if (written)
				space.write_mem(destination, oem.data(), written);

			if (written < dest_size)
			{
				const char terminator = 0;
				space.write_mem(destination + written, &terminator, 1);
			}

			if (dest_length)
				dest_length.write(static_cast<std::uint32_t>(written));

			THREAD_LOG_INFO("RtlUpcaseUnicodeToOemN(src=0x{:X}/{}, dst=0x{:X}/{}) -> '{}'",
				source, source_length, destination, dest_size, oem);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "SeAccessCheck",
		[](vcpu& cpu, const addr_t security_descriptor, const addr_t subject_context,
			const std::uint8_t subject_context_locked, const std::uint32_t desired_access,
			const std::uint32_t previously_granted, const addr_t privileges,
			const addr_t generic_mapping, const std::uint8_t access_mode,
			emu_object<std::uint32_t> granted_access,
			emu_object<std::int32_t> access_status) -> std::uint8_t
		{
			(void)cpu; (void)subject_context; (void)subject_context_locked;
			(void)previously_granted; (void)privileges; (void)generic_mapping;
			(void)access_mode;

			if (granted_access)
				granted_access.write(desired_access);

			if (access_status)
				access_status.write(0);

			THREAD_LOG_INFO("SeAccessCheck(sd=0x{:X}, desired=0x{:X}) -> granted: there is no ACL "
				"here", security_descriptor, desired_access);
			return 1;
		});

	state.redirect(mod, "IoBuildDeviceIoControlRequest",
		[st](vcpu& cpu, const std::uint32_t control_code, const addr_t device_object,
			const addr_t input_buffer, const std::uint32_t input_length,
			const addr_t output_buffer, const std::uint32_t output_length,
			const std::uint8_t internal_device_io_control,
			const addr_t event, const addr_t io_status_block) -> addr_t
		{
			constexpr int count = 2;
			const auto bytes = sizeof(_IRP) + count * sizeof(_IO_STACK_LOCATION);
			const auto irp = st->pool.allocate(bytes, irp_pool_tag, true);

			if (!irp)
				return 0;

			auto& space = *cpu.curr_addr_space();
			const auto ptr = [](const addr_t a)
			{
				return reinterpret_cast<void*>(static_cast<std::uintptr_t>(a));
			};

			const auto stack_addr = irp + sizeof(_IRP);

			_IRP body{};
			body.Type = io_type_irp;
			body.Size = static_cast<unsigned short>(bytes);
			body.StackCount = static_cast<char>(count);
			body.CurrentLocation = 1;
			body.RequestorMode = static_cast<char>(KernelMode);
			body.AssociatedIrp.SystemBuffer = ptr(input_buffer ? input_buffer : output_buffer);
			body.UserBuffer = ptr(output_buffer);
			body.UserIosb = reinterpret_cast<_IO_STATUS_BLOCK*>(ptr(io_status_block));
			body.UserEvent = reinterpret_cast<_KEVENT*>(ptr(event));
			body.Tail.Overlay.CurrentStackLocation =
				reinterpret_cast<_IO_STACK_LOCATION*>(ptr(stack_addr + sizeof(_IO_STACK_LOCATION)));

			_IO_STACK_LOCATION stack{};
			stack.MajorFunction = internal_device_io_control
				? static_cast<std::uint8_t>(0x0F) : static_cast<std::uint8_t>(irp_mj_device_control);
			stack.DeviceObject = reinterpret_cast<_DEVICE_OBJECT*>(ptr(device_object));
			stack.Parameters.DeviceIoControl.IoControlCode = control_code;
			stack.Parameters.DeviceIoControl.InputBufferLength = static_cast<std::uint32_t>(input_length);
			stack.Parameters.DeviceIoControl.OutputBufferLength = static_cast<std::uint32_t>(output_length);

			emu_object<_IRP>(space, irp).write(body);
			emu_object<_IO_STACK_LOCATION>(space, stack_addr).write(stack);

			THREAD_LOG_INFO("IoBuildDeviceIoControlRequest(code=0x{:X}, device=0x{:X}, in=0x{:X}/{}, "
				"out=0x{:X}/{}, internal={}) -> 0x{:X}", control_code, device_object,
				input_buffer, input_length, output_buffer, output_length,
				internal_device_io_control, irp);
			return irp;
		});

	state.redirect(mod, "IofCallDriver",
		[](vcpu&, const addr_t device_object, const addr_t irp) -> NTSTATUS
		{
			THREAD_LOG_INFO("IofCallDriver(device=0x{:X}, irp=0x{:X}): no driver stack here, "
				"the request completes here", device_object, irp);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlUpcaseUnicodeChar",
		[](vcpu&, char16_t ch) -> char16_t
		{
			const auto lower = static_cast<std::uint32_t>(ch);

			if (ch >= u'a' && ch <= u'z')
				ch = static_cast<char16_t>(ch - u'a' + u'A');
			else if (ch >= 0xE0 && ch <= 0xFE && ch != 0xF7)
				ch = static_cast<char16_t>(ch - 0x20);

			THREAD_LOG_INFO("RtlUpcaseUnicodeChar(0x{:X}) -> 0x{:X}",
				lower, static_cast<std::uint32_t>(ch));
			return ch;
		});

	state.redirect(mod, "RtlGetNtProductType",
		[](vcpu& cpu, emu_object<std::uint32_t> product_type) -> bool
		{
			if (product_type)
				product_type.write(static_cast<std::uint32_t>(NtProductWinNt));

			THREAD_LOG_INFO("RtlGetNtProductType() -> NtProductWinNt");
			return true;
		});

	state.redirect(mod, "PfFileInfoNotify",
		[](vcpu&, const addr_t file_info, const addr_t context) -> std::uint8_t
		{
			THREAD_LOG_INFO("PfFileInfoNotify(0x{:X}, 0x{:X}): the prefetcher is not emulated",
				file_info, context);
			return 0;
		});

	state.redirect(mod, "IoGetIommuInterfaceEx",
		[](vcpu&, const std::uint32_t version, const std::uint32_t flags,
			const addr_t interface_info) -> NTSTATUS
		{
			THREAD_LOG_INFO("IoGetIommuInterfaceEx(version={}, flags=0x{:X}, 0x{:X}): "
				"no IOMMU here", version, flags, interface_info);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlUpcaseUnicodeString",
		[st](vcpu& cpu, emu_object<_UNICODE_STRING> destination,
			emu_object<_UNICODE_STRING> source, const std::uint8_t allocate) -> NTSTATUS
		{
			if (!destination || !source)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			auto wide = win::read_unicode_string(source);

			for (auto& ch : wide)
			{
				if (ch >= u'a' && ch <= u'z')
					ch = static_cast<char16_t>(ch - u'a' + u'A');
				else if (ch >= 0xE0 && ch <= 0xFE && ch != 0xF7)
					ch = static_cast<char16_t>(ch - 0x20);
			}

			if (destination.address() == source.address())
			{
				auto desc = destination.read();
				const auto bytes = std::min<std::size_t>(wide.size() * 2, desc.MaximumLength);

				if (bytes && desc.Buffer)
					space.write_mem(reinterpret_cast<addr_t>(desc.Buffer), wide.data(), bytes);

				THREAD_LOG_INFO("RtlUpcaseUnicodeString(0x{:X}): in-place upcase of {} char(s)",
					destination.address(), bytes / 2);
				return STATUS_SUCCESS;
			}

			if (allocate)
			{
				const auto bytes = (wide.size() + 1) * sizeof(char16_t);
				const auto buffer = st->pool.allocate(bytes, pool_tag("USup"), true);

				if (!buffer)
					return STATUS_INSUFFICIENT_RESOURCES;

				space.write_mem(buffer, wide.data(), wide.size() * sizeof(char16_t));
				const char16_t nul = 0;
				space.write_mem(buffer + wide.size() * sizeof(char16_t), &nul, sizeof(nul));

				_UNICODE_STRING desc{};
				desc.Length = static_cast<std::uint16_t>(wide.size() * sizeof(char16_t));
				desc.MaximumLength = static_cast<std::uint16_t>(bytes);
				desc.Buffer = guest_ptr<char16_t>(buffer);
				destination.write(desc);
			}
			else
			{
				auto desc = destination.read();
				const auto bytes = std::min<std::size_t>(wide.size() * 2, desc.MaximumLength);

				if (bytes && desc.Buffer)
					space.write_mem(reinterpret_cast<addr_t>(desc.Buffer), wide.data(), bytes);

				desc.Length = static_cast<std::uint16_t>(bytes);
				destination.write(desc);
			}

			THREAD_LOG_INFO("RtlUpcaseUnicodeString(dst=0x{:X}, src=0x{:X}, allocate={}) -> {} char(s)",
				destination.address(), source.address(), allocate, wide.size());
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "ExQueryDepthSList",
		[](vcpu&, const addr_t head) -> std::uint16_t
		{
			THREAD_LOG_INFO("ExQueryDepthSList(0x{:X}) -> 0: the list is empty", head);
			return 0;
		});

	state.redirect(mod, "PsGetProcessCreateTimeQuadPart",
		[](vcpu&, const addr_t process) -> std::int64_t
		{
			THREAD_LOG_INFO("PsGetProcessCreateTimeQuadPart(0x{:X}) -> 0", process);
			return 0;
		});

	state.redirect(mod, "ZwDeleteFile",
		[](vcpu& cpu, emu_object<_OBJECT_ATTRIBUTES> object_attributes) -> NTSTATUS
		{
			std::string path;

			if (object_attributes)
			{
				auto& space = *cpu.curr_addr_space();
				const auto name = static_cast<addr_t>(reinterpret_cast<std::uintptr_t>(
					object_attributes.field(&_OBJECT_ATTRIBUTES::ObjectName).read()));

				if (name)
					path = narrow_wstring(win::read_unicode_string(
						emu_object<_UNICODE_STRING>(space, name)));
			}

			THREAD_LOG_INFO("ZwDeleteFile('{}'): nothing is deleted here", path);
			return STATUS_SUCCESS;
		});

}
