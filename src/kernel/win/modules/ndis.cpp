#include "ndis.hpp"
#include "../win_kernel.hpp"
#include "../objects.hpp"
#include "../status.hpp"
#include "../types.hpp"
#include "../../../util/log.hpp"
#include <algorithm>
#include <vector>

namespace
{

struct ndis_filter_host final : win_object
{
	addr_t driver_object = 0;
};

constexpr std::size_t filter_driver_body_size = 0x40;

}


void modules::register_ndis(win_kernel_state& state, proc_module& mod)
{
	auto* st = &state;

	state.redirect(mod, "NdisFRegisterFilterDriver",
		[st](vcpu& cpu, const addr_t driver_object, const addr_t driver_context,
			emu_object<void> characteristics, emu_object<addr_t> filter_driver_handle) -> NTSTATUS
		{
			if (!filter_driver_handle || !characteristics)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			const auto major = space.read_mem<std::uint8_t>(characteristics.address() + 4);
			const auto minor = space.read_mem<std::uint8_t>(characteristics.address() + 5);

			auto host = std::make_shared<ndis_filter_host>();
			host->driver_object = driver_object;

			const std::vector<std::uint8_t> body(filter_driver_body_size, 0);
			const auto addr = st->objs.create_object(0, body.data(), body.size(),
				std::move(host), prot_rw | prot_supervisor);

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			filter_driver_handle.write(addr);

			THREAD_LOG_WARN("NdisFRegisterFilterDriver(driver=0x{:X}, context=0x{:X}, "
				"ndis {}.{}) -> 0x{:X}: there is no adapter here to attach a filter to",
				driver_object, driver_context, major, minor, addr);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "NdisFDeregisterFilterDriver",
		[st](vcpu&, const addr_t filter_driver_handle)
		{
			if (!st->objs.get_object<ndis_filter_host>(filter_driver_handle))
			{
				THREAD_LOG_WARN("NdisFDeregisterFilterDriver: 0x{:X} is not a filter driver",
					filter_driver_handle);
				return;
			}

			THREAD_LOG_INFO("NdisFDeregisterFilterDriver(0x{:X})", filter_driver_handle);

			st->objs.dereference_object(filter_driver_handle);
		});

	
	state.redirect(mod, "NdisGetThreadObjectCompartmentId",
		[](vcpu&, const addr_t thread) -> std::uint32_t
		{
			THREAD_LOG_INFO("NdisGetThreadObjectCompartmentId(thread=0x{:X}) -> 0", thread);
			return 0;
		});

	state.redirect(mod, "NdisDllInitialize",
		[](vcpu&) -> NTSTATUS
		{
			THREAD_LOG_INFO("NdisDllInitialize() -> 0");
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "NdisGetVersion",
		[](vcpu&) -> std::uint32_t
		{
			constexpr std::uint32_t ndis_6_30 = 0x0006001E;
			THREAD_LOG_INFO("NdisGetVersion() -> 0x{:X}", ndis_6_30);
			return ndis_6_30;
		});

	state.redirect(mod, "NdisAllocateGenericObject",
		[st](vcpu&, const addr_t driver_handle, const std::uint32_t pool_tag_value,
			const std::uint32_t size) -> addr_t
		{
			const auto body = std::max<std::size_t>(sizeof(std::uint64_t) * 2, size);
			const auto addr = st->pool.allocate(body, pool_tag_value ? pool_tag_value : pool_tag("Ndis"), true);

			THREAD_LOG_INFO("NdisAllocateGenericObject(driver=0x{:X}, size={}, tag='{}') -> 0x{:X}",
				driver_handle, size, pool_tag_name(pool_tag_value), addr);

			return addr;
		});

	state.redirect(mod, "NdisFreeGenericObject",
		[st](vcpu&, const addr_t generic_object)
		{
			THREAD_LOG_INFO("NdisFreeGenericObject(0x{:X})", generic_object);
			st->pool.free(generic_object);
		});

	state.redirect(mod, "NdisAllocateMemoryWithTag",
		[st](vcpu&, const addr_t virtual_address, const std::uint32_t length,
			const std::uint32_t tag) -> addr_t
		{
			const auto addr = st->pool.allocate(length ? length : 1, tag, true);
			if (virtual_address)
				st->kernel_space().write_mem<std::uint64_t>(virtual_address, addr);

			THREAD_LOG_INFO("NdisAllocateMemoryWithTag(out=0x{:X}, length={}, tag='{}') -> 0x{:X}",
				virtual_address, length, pool_tag_name(tag), addr);

			return addr ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
		});

	state.redirect(mod, "NdisAllocateMemoryWithTagPriority",
		[st](vcpu&, const addr_t handle, const std::uint32_t length, const std::uint32_t tag,
			const std::int32_t priority) -> addr_t
		{
			const auto addr = st->pool.allocate(length ? length : 1, tag, true);

			THREAD_LOG_INFO("NdisAllocateMemoryWithTagPriority(handle=0x{:X}, length={}, tag='{}', "
				"priority={}) -> 0x{:X}", handle, length, pool_tag_name(tag), priority, addr);

			return addr ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
		});

	state.redirect(mod, "NdisFreeMemory",
		[st](vcpu&, const addr_t virtual_address, const std::uint32_t length,
			const std::uint32_t memory_flags)
		{
			(void)length;
			(void)memory_flags;
			THREAD_LOG_INFO("NdisFreeMemory(0x{:X})", virtual_address);
			st->pool.free(virtual_address);
		});

	state.redirect(mod, "NdisInitializeEvent",
		[](vcpu& cpu, const addr_t event, const addr_t name, const std::uint8_t event_type)
		{
			if (event)
			{
				const std::vector<std::uint8_t> zeros(0x20, 0);
				cpu.curr_addr_space()->write_mem(event, zeros.data(), zeros.size());
			}

			THREAD_LOG_INFO("NdisInitializeEvent(0x{:X}, name=0x{:X}, type={})",
				event, name, event_type);
		});

	state.redirect(mod, "NdisInitializeReadWriteLock",
		[](vcpu& cpu, const addr_t lock_address)
		{
			if (lock_address)
			{
				const std::vector<std::uint8_t> zeros(0x20, 0);
				cpu.curr_addr_space()->write_mem(lock_address, zeros.data(), zeros.size());
			}

			THREAD_LOG_INFO("NdisInitializeReadWriteLock(0x{:X})", lock_address);
		});

	state.redirect(mod, "NdisConvertNtStatusToNdisStatus",
		[](vcpu&, const std::uint32_t status) -> std::uint32_t
		{
			THREAD_LOG_INFO("NdisConvertNtStatusToNdisStatus(0x{:X}) -> same", status);
			return status;
		});

	
	
	state.redirect(mod, "NdisMRegisterMiniportDriver",
		[st](vcpu&, const addr_t driver_object, const addr_t registry_path,
			const addr_t wrapper_context, const addr_t characteristics,
			emu_object<addr_t> miniport_driver_handle) -> std::int32_t
		{
			if (!miniport_driver_handle)
				return static_cast<std::int32_t>(STATUS_INVALID_PARAMETER);

			const auto handle = st->pool.allocate(0x40, pool_tag("Ndis"), true);
			if (!handle)
				return static_cast<std::int32_t>(STATUS_INSUFFICIENT_RESOURCES);

			miniport_driver_handle.write(handle);
			THREAD_LOG_INFO("NdisMRegisterMiniportDriver(driver=0x{:X}, characteristics=0x{:X}) "
				"-> 0x{:X}: no adapter here", driver_object, characteristics, handle);
			(void)registry_path;
			(void)wrapper_context;
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisRegisterProtocolDriver",
		[st](vcpu&, const addr_t driver_object, const addr_t protocol_driver_characteristics,
			emu_object<addr_t> protocol_driver_handle) -> std::int32_t
		{
			if (!protocol_driver_handle)
				return static_cast<std::int32_t>(STATUS_INVALID_PARAMETER);

			const auto handle = st->pool.allocate(0x40, pool_tag("Ndis"), true);
			if (!handle)
				return static_cast<std::int32_t>(STATUS_INSUFFICIENT_RESOURCES);

			protocol_driver_handle.write(handle);
			THREAD_LOG_INFO("NdisRegisterProtocolDriver(driver=0x{:X}, characteristics=0x{:X}) "
				"-> 0x{:X}: no adapter here", driver_object, protocol_driver_characteristics, handle);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisRegisterDeviceEx",
		[st](vcpu&, const addr_t ndis_handle, const addr_t attributes,
			emu_object<addr_t> device_object_out, emu_object<addr_t> ndis_device_handle) -> std::int32_t
		{
			if (!device_object_out || !ndis_device_handle)
				return static_cast<std::int32_t>(STATUS_INVALID_PARAMETER);

			auto& space = st->kernel_space();
			std::string name;
			std::uint32_t extension_size = 0;

			if (attributes)
			{
				const auto name_ptr = space.read_mem<addr_t>(attributes + 0x08);
				if (name_ptr)
					name = narrow_wstring(win::read_unicode_string(
						emu_object<_UNICODE_STRING>(space, name_ptr)));
				extension_size = space.read_mem<std::uint32_t>(attributes + 0x20);
			}

			const auto extension_bytes = (extension_size + 7) & ~std::uint32_t{7};
			const auto body_size = sizeof(_DEVICE_OBJECT) + extension_bytes;

			auto host = std::make_shared<device_host>();
			host->name = name;

			const std::vector<std::uint8_t> body(body_size, 0);
			const auto addr = st->objs.create_object(0, body.data(), body.size(),
				std::move(host), prot_rw | prot_supervisor);

			if (!addr)
				return static_cast<std::int32_t>(STATUS_INSUFFICIENT_RESOURCES);

			_DEVICE_OBJECT device{};
			device.Type = io_type_device;
			device.Size = static_cast<unsigned short>(body_size);
			device.ReferenceCount = 1;
			device.DeviceType = 0x22;
			device.StackSize = 1;
			if (extension_bytes)
				device.DeviceExtension = guest_ptr<void>(addr + sizeof(_DEVICE_OBJECT));

			emu_object<_DEVICE_OBJECT>(space, addr).write(device);
			if (!name.empty())
				st->register_device(name, addr);

			device_object_out.write(addr);
			ndis_device_handle.write(addr);

			THREAD_LOG_INFO("NdisRegisterDeviceEx(handle=0x{:X}, name='{}', extension=0x{:X}) "
				"-> device=0x{:X}: there is no PnP here, the device stays idle",
				ndis_handle, name, extension_size, addr);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisDeregisterDeviceEx",
		[](vcpu&, const addr_t ndis_device_handle)
		{
			THREAD_LOG_INFO("NdisDeregisterDeviceEx(0x{:X})", ndis_device_handle);
		});

	state.redirect(mod, "NdisGetDeviceReservedExtension",
		[st](vcpu&, const addr_t device_object) -> addr_t
		{
			if (!device_object)
				return 0;

			auto& space = st->kernel_space();
			const auto extension = space.read_mem<addr_t>(device_object + 0x40);
			THREAD_LOG_INFO("NdisGetDeviceReservedExtension(device=0x{:X}) -> 0x{:X}",
				device_object, extension);
			return extension;
		});

	state.redirect(mod, "NdisMDeregisterMiniportDriver",
		[](vcpu&, const addr_t miniport_driver_handle)
		{
			THREAD_LOG_INFO("NdisMDeregisterMiniportDriver(0x{:X}): no adapter was started",
				miniport_driver_handle);
		});

	state.redirect(mod, "NdisDeregisterProtocolDriver",
		[](vcpu&, const addr_t protocol_driver_handle)
		{
			THREAD_LOG_INFO("NdisDeregisterProtocolDriver(0x{:X}): no adapter was started",
				protocol_driver_handle);
		});

	state.redirect(mod, "NdisSetOptionalHandlers",
		[](vcpu&, const addr_t handle, const addr_t optional_handlers) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisSetOptionalHandlers(handle=0x{:X}, handlers=0x{:X}) "
				"-> success: nothing here calls them", handle, optional_handlers);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisRegisterProtocol",
		[st](vcpu&, emu_object<std::uint32_t> status_out, emu_object<addr_t> handle_out,
			const addr_t characteristics, const std::uint32_t characteristics_length)
		{
			const auto handle = st->pool.allocate(0x40, pool_tag("Ndis"), true);
			if (status_out)
				status_out.write(handle ? 0 : static_cast<std::uint32_t>(STATUS_INSUFFICIENT_RESOURCES));
			if (handle_out)
				handle_out.write(handle);
			THREAD_LOG_INFO("NdisRegisterProtocol(chars=0x{:X}, length={}) -> 0x{:X}: "
				"no adapter here", characteristics, characteristics_length, handle);
		});

	state.redirect(mod, "NdisOpenConfigurationEx",
		[st](vcpu&, const addr_t configuration_object, emu_object<addr_t> handle_out) -> std::int32_t
		{
			if (!handle_out)
				return static_cast<std::int32_t>(STATUS_INVALID_PARAMETER);

			const auto handle = st->pool.allocate(0x40, pool_tag("Ndis"), true);
			if (!handle)
				return static_cast<std::int32_t>(STATUS_INSUFFICIENT_RESOURCES);

			handle_out.write(handle);
			THREAD_LOG_INFO("NdisOpenConfigurationEx(object=0x{:X}) -> 0x{:X}: no configuration here",
				configuration_object, handle);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisOpenConfigurationKeyByName",
		[st](vcpu&, const addr_t configuration_handle, const addr_t subkey_name,
			emu_object<addr_t> subkey_handle_out) -> std::int32_t
		{
			if (!subkey_handle_out)
				return static_cast<std::int32_t>(STATUS_INVALID_PARAMETER);

			const auto handle = st->pool.allocate(0x40, pool_tag("Ndis"), true);
			if (!handle)
				return static_cast<std::int32_t>(STATUS_INSUFFICIENT_RESOURCES);

			subkey_handle_out.write(handle);
			THREAD_LOG_INFO("NdisOpenConfigurationKeyByName(handle=0x{:X}, name=0x{:X}) -> 0x{:X}: "
				"empty configuration", configuration_handle, subkey_name, handle);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisCloseConfiguration",
		[](vcpu&, const addr_t configuration_handle)
		{
			THREAD_LOG_INFO("NdisCloseConfiguration(0x{:X})", configuration_handle);
		});

	state.redirect(mod, "NdisDeregisterProtocol",
		[](vcpu&, emu_object<std::uint32_t> status_out, const addr_t protocol_handle)
		{
			if (status_out)
				status_out.write(0);
			THREAD_LOG_INFO("NdisDeregisterProtocol(0x{:X}): no adapter was started",
				protocol_handle);
		});

	state.redirect(mod, "NdisReadConfiguration",
		[](vcpu&, emu_object<std::uint32_t> status_out, emu_object<addr_t> parameter_out,
			const addr_t configuration_handle, const addr_t keyword, const std::uint32_t parameter_type)
		{
			if (status_out)
				status_out.write(static_cast<std::uint32_t>(STATUS_UNSUCCESSFUL));
			if (parameter_out)
				parameter_out.write(0);
			THREAD_LOG_INFO("NdisReadConfiguration(handle=0x{:X}, keyword=0x{:X}, type={}) "
				"-> not found", configuration_handle, keyword, parameter_type);
		});

	
	
	state.redirect(mod, "NdisAllocateRWLock",
		[st](vcpu&, const addr_t binding_handle) -> addr_t
		{
			const auto lock = st->pool.allocate(0x40, pool_tag("Ndis"), true);

			THREAD_LOG_INFO("NdisAllocateRWLock(handle=0x{:X}) -> 0x{:X}", binding_handle, lock);
			return lock;
		});

	state.redirect(mod, "NdisFreeRWLock",
		[st](vcpu&, const addr_t lock)
		{
			THREAD_LOG_INFO("NdisFreeRWLock(0x{:X})", lock);
			st->pool.free(lock);
		});

	state.redirect(mod, "NdisAcquireRWLockRead",
		[](vcpu& cpu, const addr_t lock, const addr_t lock_state, const std::uint8_t flags)
		{
			THREAD_LOG_INFO("NdisAcquireRWLockRead(lock=0x{:X}, state=0x{:X}, flags=0x{:X}) -> acquired",
				lock, lock_state, flags);

			if (lock_state)
				cpu.curr_addr_space()->write_mem<std::uint64_t>(lock_state, 0);
		});

	state.redirect(mod, "NdisAcquireRWLockWrite",
		[](vcpu& cpu, const addr_t lock, const addr_t lock_state, const std::uint8_t flags)
		{
			THREAD_LOG_INFO("NdisAcquireRWLockWrite(lock=0x{:X}, state=0x{:X}, flags=0x{:X}) -> acquired",
				lock, lock_state, flags);

			if (lock_state)
				cpu.curr_addr_space()->write_mem<std::uint64_t>(lock_state, 0);
		});

	state.redirect(mod, "NdisReleaseRWLock",
		[](vcpu&, const addr_t lock, const addr_t lock_state)
		{
			THREAD_LOG_INFO("NdisReleaseRWLock(lock=0x{:X}, state=0x{:X})", lock, lock_state);
		});

	
	state.redirect(mod, "NdisAllocateNetBufferListPool",
		[st](vcpu&, const addr_t handle, const addr_t parameters) -> addr_t
		{
			const auto pool = st->pool.allocate(0x40, pool_tag("Ndis"), true);
			THREAD_LOG_INFO("NdisAllocateNetBufferListPool(handle=0x{:X}, params=0x{:X}) -> 0x{:X}",
				handle, parameters, pool);
			return pool;
		});

	state.redirect(mod, "NdisAllocateNetBufferPool",
		[st](vcpu&, const addr_t handle, const addr_t parameters) -> addr_t
		{
			const auto pool = st->pool.allocate(0x40, pool_tag("Ndis"), true);
			THREAD_LOG_INFO("NdisAllocateNetBufferPool(handle=0x{:X}, params=0x{:X}) -> 0x{:X}",
				handle, parameters, pool);
			return pool;
		});

	state.redirect(mod, "NdisInitializeWrapper",
		[st](vcpu& cpu, emu_object<addr_t> wrapper_handle, const addr_t system_specific1,
			const addr_t system_specific2, const addr_t system_specific3) -> std::int32_t
		{
			if (!wrapper_handle)
				return static_cast<std::int32_t>(STATUS_INVALID_PARAMETER);

			const auto addr = st->pool.allocate(0x40, pool_tag("Ndis"), true);

			if (!addr)
				return static_cast<std::int32_t>(STATUS_INSUFFICIENT_RESOURCES);

			wrapper_handle.write(addr);
			THREAD_LOG_INFO("NdisInitializeWrapper(out=0x{:X}) -> 0x{:X}",
				wrapper_handle.address(), addr);
			(void)cpu; (void)system_specific1; (void)system_specific2; (void)system_specific3;
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisGetRoutineAddress",
		[m = &mod](vcpu& cpu, emu_object<_UNICODE_STRING> routine_name) -> addr_t
		{
			const auto name = narrow_wstring(win::read_unicode_string(routine_name));
			const auto addr = m->find_export(name).value_or(0);

			THREAD_LOG_INFO("NdisGetRoutineAddress('{}') -> 0x{:X}", name, addr);
			(void)cpu;
			return addr;
		});

	state.redirect(mod, "NdisGroupMaxProcessorCount",
		[](vcpu& cpu, const std::uint16_t group_number) -> std::uint32_t
		{
			constexpr std::uint16_t all_processor_groups = 0xFFFF;
			const auto count = (group_number == 0 || group_number == all_processor_groups)
				? static_cast<std::uint32_t>(cpu.emu()->cpus().size()) : 0;

			THREAD_LOG_INFO("NdisGroupMaxProcessorCount(group={}) -> {}", group_number, count);
			return count;
		});

	state.redirect(mod, "NdisSystemProcessorCount",
		[](vcpu& cpu) -> std::uint32_t
		{
			const auto count = static_cast<std::uint32_t>(cpu.emu()->cpus().size());
			THREAD_LOG_INFO("NdisSystemProcessorCount() -> {}", count);
			return count;
		});

	state.redirect(mod, "NdisIfRegisterProvider",
		[st](vcpu&, const addr_t characteristics, emu_object<addr_t> provider_handle) -> std::int32_t
		{
			if (!provider_handle)
				return static_cast<std::int32_t>(STATUS_INVALID_PARAMETER);

			const auto addr = st->pool.allocate(0x40, pool_tag("Ndis"), true);

			if (!addr)
				return static_cast<std::int32_t>(STATUS_INSUFFICIENT_RESOURCES);

			provider_handle.write(addr);
			THREAD_LOG_INFO("NdisIfRegisterProvider(characteristics=0x{:X}) -> 0x{:X}",
				characteristics, addr);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisWriteEventLogEntry",
		[](vcpu&, const addr_t handle, const std::int32_t error_code,
			const std::uint32_t unique_event_value, const std::uint32_t number_of_sub_strings,
			const addr_t string_list, const std::uint32_t data_size,
			const addr_t data) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisWriteEventLogEntry(handle=0x{:X}, error=0x{:X}, event={}, "
				"strings={}, data={} bytes): nothing here keeps an event log",
				handle, static_cast<std::uint32_t>(error_code), unique_event_value,
				number_of_sub_strings, data_size);
			(void)string_list; (void)data;
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisConvertNdisStatusToNtStatus",
		[](vcpu&, const std::int32_t status) -> NTSTATUS
		{
			THREAD_LOG_INFO("NdisConvertNdisStatusToNtStatus(0x{:X}) -> same",
				static_cast<std::uint32_t>(status));
			return static_cast<NTSTATUS>(status);
		});

	
	state.redirect(mod, "NdisSetEvent",
		[](vcpu&, const addr_t event) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisSetEvent(0x{:X})", event);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisResetEvent",
		[](vcpu&, const addr_t event) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisResetEvent(0x{:X})", event);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisWaitEvent",
		[](vcpu&, const addr_t event, const std::uint32_t milliseconds) -> bool
		{
			THREAD_LOG_INFO("NdisWaitEvent(0x{:X}, {} ms) -> signalled", event, milliseconds);
			return true;
		});

	state.redirect(mod, "NdisAcquireReadWriteLock",
		[](vcpu&, const addr_t lock, const bool write_lock, const addr_t lock_state)
		{
			THREAD_LOG_INFO("NdisAcquireReadWriteLock(lock=0x{:X}, write={}, state=0x{:X}) -> acquired",
				lock, write_lock, lock_state);
		});

	state.redirect(mod, "NdisReleaseReadWriteLock",
		[](vcpu&, const addr_t lock, const addr_t lock_state)
		{
			THREAD_LOG_INFO("NdisReleaseReadWriteLock(lock=0x{:X}, state=0x{:X})", lock, lock_state);
		});

	state.redirect(mod, "NdisAllocateTimerObject",
		[st](vcpu&, const addr_t handle, const addr_t characteristics,
			emu_object<addr_t> timer_object) -> std::int32_t
		{
			if (!timer_object)
				return static_cast<std::int32_t>(STATUS_INVALID_PARAMETER);

			const auto addr = st->pool.allocate(0x40, pool_tag("Ndis"), true);

			if (!addr)
				return static_cast<std::int32_t>(STATUS_INSUFFICIENT_RESOURCES);

			timer_object.write(addr);
			THREAD_LOG_INFO("NdisAllocateTimerObject(handle=0x{:X}, characteristics=0x{:X}) -> 0x{:X}",
				handle, characteristics, addr);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	
	state.redirect(mod, "NdisSetTimerObject",
		[](vcpu&, const addr_t timer_object, const std::int64_t due_time,
			const std::uint32_t period, const addr_t function_context) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisSetTimerObject(0x{:X}, due={}, period={}, context=0x{:X}): "
				"nothing here walks a timer list, so it will not fire",
				timer_object, due_time, period, function_context);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisCancelTimerObject",
		[](vcpu&, const addr_t timer_object) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisCancelTimerObject(0x{:X})", timer_object);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisFreeTimerObject",
		[st](vcpu&, const addr_t timer_object)
		{
			THREAD_LOG_INFO("NdisFreeTimerObject(0x{:X})", timer_object);
			st->pool.free(timer_object);
		});

	state.redirect(mod, "NdisQueryDiagnosticSetting",
		[](vcpu&, const addr_t handle, const std::uint32_t setting, const addr_t value)
			-> std::int32_t
		{
			THREAD_LOG_INFO("NdisQueryDiagnosticSetting(handle=0x{:X}, setting={}, out=0x{:X}) "
				"-> not supported", handle, setting, value);
			return static_cast<std::int32_t>(STATUS_NOT_SUPPORTED);
		});

	state.redirect(mod, "NdisMRegisterMiniport",
		[](vcpu&, const addr_t wrapper, const addr_t characteristics,
			const std::uint32_t length) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisMRegisterMiniport(wrapper=0x{:X}, characteristics=0x{:X}, "
				"length={}) -> success: there is no adapter here", wrapper, characteristics, length);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisMRegisterUnloadHandler",
		[](vcpu&, const addr_t wrapper, const addr_t handler)
		{
			THREAD_LOG_INFO("NdisMRegisterUnloadHandler(wrapper=0x{:X}, handler=0x{:X})",
				wrapper, handler);
		});

	state.redirect(mod, "NdisMRegisterWdiMiniportDriver",
		[](vcpu&, const addr_t driver_object, const addr_t registry_path,
			const addr_t characteristics, const addr_t handle) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisMRegisterWdiMiniportDriver(driver=0x{:X}, chars=0x{:X}) "
				"-> success: there is no adapter here", driver_object, characteristics);
			(void)registry_path; (void)handle;
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisMDeregisterWdiMiniportDriver",
		[](vcpu&, const addr_t driver_handle)
		{
			THREAD_LOG_INFO("NdisMDeregisterWdiMiniportDriver(0x{:X})", driver_handle);
		});

	state.redirect(mod, "NdisLWMRegisterMiniportDriver",
		[](vcpu&, const addr_t driver_object, const addr_t characteristics,
			const addr_t handle) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisLWMRegisterMiniportDriver(driver=0x{:X}, chars=0x{:X}) "
				"-> success: there is no adapter here", driver_object, characteristics);
			(void)handle;
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisGeneratePartialCancelId", []() -> std::uint8_t
	{
		THREAD_LOG_INFO("NdisGeneratePartialCancelId() -> 0");
		return 0;
	});

	state.redirect(mod, "NdisAllocateIoWorkItem",
		[st](vcpu&, const addr_t adapter_handle) -> addr_t
		{
			const auto work_item = st->pool.allocate(0x40, pool_tag("Ndis"), true);
			THREAD_LOG_INFO("NdisAllocateIoWorkItem(adapter=0x{:X}) -> 0x{:X}",
				adapter_handle, work_item);
			return work_item;
		});

	state.redirect(mod, "NdisQueueIoWorkItem",
		[](vcpu&, const addr_t work_item, const addr_t routine, const addr_t context)
			-> std::int32_t
		{
			THREAD_LOG_INFO("NdisQueueIoWorkItem(item=0x{:X}, routine=0x{:X}, context=0x{:X}) "
				": accepted, and nothing here runs work items", work_item, routine, context);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "KLoaderRegisterModule",
		[](vcpu&, const addr_t module, const addr_t a1, const std::uint32_t a2) -> std::int32_t
		{
			THREAD_LOG_INFO("KLoaderRegisterModule(module=0x{:X}, a1=0x{:X}, a2={})",
				module, a1, a2);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisFreeNetBufferListPool",
		[st](vcpu&, const addr_t pool) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisFreeNetBufferListPool(0x{:X})", pool);
			st->pool.free(pool);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisFreeNetBufferPool",
		[st](vcpu&, const addr_t pool) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisFreeNetBufferPool(0x{:X})", pool);
			st->pool.free(pool);
			return static_cast<std::int32_t>(STATUS_SUCCESS);
		});

	state.redirect(mod, "NdisTerminateWrapper",
		[](vcpu&, const addr_t wrapper, const addr_t system_specific)
		{
			THREAD_LOG_INFO("NdisTerminateWrapper(wrapper=0x{:X}, system=0x{:X})",
				wrapper, system_specific);
		});

	state.redirect(mod, "NdisFreeMemoryWithTag",
		[st](vcpu&, const addr_t virtual_address, const std::uint32_t tag)
		{
			THREAD_LOG_INFO("NdisFreeMemoryWithTag(0x{:X}, tag='{}')",
				virtual_address, pool_tag_name(tag));
			st->pool.free(virtual_address);
		});
}
