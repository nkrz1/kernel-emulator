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
		[](vcpu&, const addr_t driver_object, const addr_t registry_path,
			const addr_t wrapper_context, const addr_t characteristics,
			const addr_t miniport_driver_handle) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisMRegisterMiniportDriver(driver=0x{:X}, characteristics=0x{:X}) "
				"-> failure: no adapter here", driver_object, characteristics);
			(void)registry_path;
			(void)wrapper_context;
			(void)miniport_driver_handle;
			return static_cast<std::int32_t>(STATUS_UNSUCCESSFUL);
		});

	state.redirect(mod, "NdisRegisterProtocolDriver",
		[](vcpu&, const addr_t driver_object, const addr_t protocol_driver_characteristics,
			const addr_t protocol_driver_handle) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisRegisterProtocolDriver(driver=0x{:X}, characteristics=0x{:X}) "
				"-> failure: no adapter here", driver_object, protocol_driver_characteristics);
			(void)protocol_driver_handle;
			return static_cast<std::int32_t>(STATUS_UNSUCCESSFUL);
		});

	state.redirect(mod, "NdisRegisterDeviceEx",
		[](vcpu&, const addr_t driver_handle, const addr_t device_object,
			const addr_t device_name, const addr_t device_characteristics,
			const addr_t ndis_device_handle) -> std::int32_t
		{
			THREAD_LOG_INFO("NdisRegisterDeviceEx(driver=0x{:X}, name=0x{:X}) -> failure: "
				"no device here", driver_handle, device_name);
			(void)device_object;
			(void)device_characteristics;
			(void)ndis_device_handle;
			return static_cast<std::int32_t>(STATUS_UNSUCCESSFUL);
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

	state.redirect(mod, "NdisFreeMemoryWithTag",
		[st](vcpu&, const addr_t virtual_address, const std::uint32_t tag)
		{
			THREAD_LOG_INFO("NdisFreeMemoryWithTag(0x{:X}, tag='{}')",
				virtual_address, pool_tag_name(tag));
			st->pool.free(virtual_address);
		});
}
