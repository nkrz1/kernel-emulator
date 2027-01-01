#include "nt_lock_ops.hpp"
#include "../win_kernel.hpp"
#include "../dispatcher.hpp"
#include "../pool.hpp"
#include "../rundown.hpp"
#include "../thread.hpp"
#include "../status.hpp"
#include "../types.hpp"
#include "../../../util/log.hpp"
#include <memory>
#include <mutex>
#include <string_view>
#include <unordered_map>

namespace
{


enum ex_push_lock_state : std::uint64_t
{
	push_lock_locked          = 0x1,
	push_lock_waiting         = 0x2,
	push_lock_multiple_shared = 0x8,
	push_lock_share_increment = 0x10,
	push_lock_state_mask      = 0xF,
};


constexpr std::uint32_t push_lock_known_flags = 0x7;

enum eresource_flag : std::uint16_t
{
	
	resource_owned_exclusive = 0x80,
};


constexpr std::uint32_t owner_flag_mask = 0x7;
constexpr std::uint32_t owner_count_shift = 3;


constexpr std::uint32_t largest_cache_line = 64;

addr_t current_ethread(vcpu& cpu)
{
	const auto t = std::dynamic_pointer_cast<win_thread>(cpu.thread());
	return (t && t->ethread()) ? t->ethread().address() : 0;
}

struct push_lock_ctx
{
	struct waiter
	{
		addr_t event = 0;
		addr_t thread = 0;
		bool shared = false;
	};

	std::mutex mtx;
	std::unordered_map<addr_t, waiter> waiters;
};

void take_push_lock(emu_object<std::uint64_t> push_lock, vcpu& cpu,
	const std::uint32_t flags, const bool shared, const std::string_view who,
	push_lock_ctx& waiters)
{
	if (flags & ~push_lock_known_flags)
		THREAD_LOG_ERR("{}: flags 0x{:X} are not a push lock's", who, flags);

	const auto value = push_lock.read();
	const auto shares = value / push_lock_share_increment;

	if ((value & push_lock_locked) && (shares == 0 || !shared))
	{
		const auto owner = current_ethread(cpu);
		const auto t = std::dynamic_pointer_cast<win_thread>(cpu.thread());

		if (owner && t)
		{
			addr_t event = 0;
			{
				std::scoped_lock lock(waiters.mtx);
				auto& slot = waiters.waiters[push_lock.address()];

				if (!slot.event)
				{
					auto& space = *cpu.curr_addr_space();
					const auto addr = space.alloc(sizeof(_KEVENT),
						prot_rw | prot_supervisor);

					if (addr)
					{
						emu_object<_KEVENT> ev(space, addr);
						win::init_dispatcher(ev, win::event_notification_object, 0);
						slot.event = addr;
					}
				}

				slot.thread = owner;
				slot.shared = shared;
				event = slot.event;
			}

			if (event)
			{
				win_thread::wait_state w{};
				w.objects = { event };
				w.all = false;

				t->begin_wait(std::move(w));
				t->try_satisfy(*cpu.curr_addr_space());
				thread_scheduler::yield_current(cpu);

				THREAD_LOG_INFO("{}: 0x{:X} is already held, so this thread waits",
					who, push_lock.address());
				return;
			}
		}

		THREAD_LOG_ERR("{}: 0x{:X} is already held and nothing here can wait",
			who, push_lock.address());
		return;
	}

	const auto taken = shared
		? ((value | push_lock_locked) + push_lock_share_increment)
			| (shares ? push_lock_multiple_shared : 0)
		: (value | push_lock_locked);

	push_lock.write(taken);

	THREAD_LOG_INFO("{}(lock=0x{:X}, flags=0x{:X}) -> 0x{:X}",
		who, push_lock.address(), flags, taken);
}

void give_push_lock(emu_object<std::uint64_t> push_lock, vcpu& cpu,
	const std::uint32_t flags, const std::string_view who,
	win_kernel_state& state, push_lock_ctx& waiters)
{
	if (flags & ~push_lock_known_flags)
		THREAD_LOG_ERR("{}: flags 0x{:X} are not a push lock's", who, flags);

	const auto value = push_lock.read();

	if (!(value & push_lock_locked))
	{
		THREAD_LOG_ERR("{}: 0x{:X} was not held", who, push_lock.address());
		return;
	}

	if (value & push_lock_waiting)
		THREAD_LOG_ERR("{}: 0x{:X} has waiters that nothing will wake", who, push_lock.address());

	addr_t waiter_thread = 0;
	addr_t waiter_event = 0;
	bool waiter_shared = false;
	{
		std::scoped_lock lock(waiters.mtx);
		auto it = waiters.waiters.find(push_lock.address());

		if (it != waiters.waiters.end() && it->second.thread)
		{
			waiter_thread = it->second.thread;
			waiter_event = it->second.event;
			waiter_shared = it->second.shared;
			it->second.thread = 0;
		}
	}

	if (waiter_thread && waiter_event)
	{
		push_lock.write(waiter_shared
			? (push_lock_locked + push_lock_share_increment)
			: push_lock_locked);

		auto& space = *cpu.curr_addr_space();
		win::set_state_at(space, waiter_event, 1);
		state.sys_proc->wake_waiters(space, waiter_event);

		THREAD_LOG_INFO("{}(lock=0x{:X}, flags=0x{:X}): handed to waiting thread 0x{:X}",
			who, push_lock.address(), flags, waiter_thread);
		return;
	}

	const auto released = (value & ~push_lock_state_mask) <= push_lock_share_increment
		? 0
		: value - push_lock_share_increment;

	push_lock.write(released);

	THREAD_LOG_INFO("{}(lock=0x{:X}, flags=0x{:X}) -> 0x{:X}",
		who, push_lock.address(), flags, released);
}


std::uint32_t owner_count(const emu_object<_ERESOURCE>& resource)
{
	return resource.field(&_ERESOURCE::OwnerEntry).field(&_OWNER_ENTRY::TableSize).read()
		>> owner_count_shift;
}

void set_owner(const emu_object<_ERESOURCE>& resource, const addr_t owner_thread,
	const std::uint32_t count)
{
	auto entry = resource.field(&_ERESOURCE::OwnerEntry);

	entry.field(&_OWNER_ENTRY::OwnerThread).write(owner_thread);
	entry.field(&_OWNER_ENTRY::TableSize).write(
		(entry.field(&_OWNER_ENTRY::TableSize).read() & owner_flag_mask)
			| (count << owner_count_shift));
}

struct resource_waiter_ctx
{
	struct waiter
	{
		addr_t event = 0;
		addr_t thread = 0;
		bool exclusive = false;
	};

	std::mutex mtx;
	std::unordered_map<addr_t, waiter> waiters;
};

bool take_resource(const emu_object<_ERESOURCE>& resource, vcpu& cpu,
	const bool exclusive, const std::uint8_t wait, const std::string_view who,
	resource_waiter_ctx& waiters)
{
	const auto owner = current_ethread(cpu);
	const auto entries = resource.field(&_ERESOURCE::ActiveEntries).read();
	const auto flag = resource.field(&_ERESOURCE::Flag).read();
	const auto held_exclusive = (flag & resource_owned_exclusive) != 0;
	const auto held_by = resource.field(&_ERESOURCE::OwnerEntry)
		.field(&_OWNER_ENTRY::OwnerThread).read();

	if (entries == 0)
	{
		resource.field(&_ERESOURCE::Flag).write(static_cast<std::uint16_t>(
			exclusive ? (flag | resource_owned_exclusive) : (flag & ~resource_owned_exclusive)));

		set_owner(resource, owner, 1);
		resource.field(&_ERESOURCE::ActiveEntries).write(1);
		resource.field(&_ERESOURCE::ActiveCount).write(1);

		THREAD_LOG_INFO("{}(resource=0x{:X}, wait={}) -> true", who, resource.address(), wait);

		return true;
	}

	if (held_by == owner || (!exclusive && !held_exclusive))
	{
		if (held_by != owner)
		{
			resource.field(&_ERESOURCE::ActiveEntries).write(entries + 1);
			resource.field(&_ERESOURCE::ActiveCount).write(
				static_cast<std::int16_t>(resource.field(&_ERESOURCE::ActiveCount).read() + 1));
		}

		set_owner(resource, owner, owner_count(resource) + 1);

		THREAD_LOG_INFO("{}(resource=0x{:X}, wait={}): recursive -> true",
			who, resource.address(), wait);

		return true;
	}

	if (wait && owner)
	{
		if (const auto t = std::dynamic_pointer_cast<win_thread>(cpu.thread()))
		{
			addr_t event = 0;
			{
				std::scoped_lock lock(waiters.mtx);
				auto& slot = waiters.waiters[resource.address()];

				if (!slot.event)
				{
					auto& space = *cpu.curr_addr_space();
					const auto addr = space.alloc(sizeof(_KEVENT),
						prot_rw | prot_supervisor);

					if (addr)
					{
						emu_object<_KEVENT> ev(space, addr);
						win::init_dispatcher(ev, win::event_notification_object, 0);
						slot.event = addr;
					}
				}

				slot.thread = owner;
				slot.exclusive = exclusive;
				event = slot.event;
			}

			if (event)
			{
				win_thread::wait_state w{};
				w.objects = { event };
				w.all = false;
				w.return_true = true;

				t->begin_wait(std::move(w));
				t->try_satisfy(*cpu.curr_addr_space());
				thread_scheduler::yield_current(cpu);

				THREAD_LOG_INFO("{}: 0x{:X} is held by thread 0x{:X}, so this thread waits",
					who, resource.address(), held_by);

				return false;
			}
		}
	}

	if (wait)
		THREAD_LOG_ERR("{}: 0x{:X} is held by thread 0x{:X} and nothing here can wait",
			who, resource.address(), held_by);
	else
		THREAD_LOG_INFO("{}(resource=0x{:X}, wait=0) -> false", who, resource.address());

	return false;
}

}


void modules::register_ntoskrnl_lock_ops(win_kernel_state& state, proc_module& mod)
{
	auto* st = &state;
	auto resource_waiters = std::make_shared<resource_waiter_ctx>();
	auto push_lock_waiters = std::make_shared<push_lock_ctx>();

	
	
	state.redirect(mod, "KeInitializeSpinLock",
		[](vcpu&, emu_object<std::uint64_t> spin_lock)
		{
			if (!spin_lock)
				return;

			spin_lock.write(0);

			THREAD_LOG_INFO("KeInitializeSpinLock(lock=0x{:X})", spin_lock.address());
		});

	
	
	state.redirect(mod, "ExInitializeRundownProtection",
		[](vcpu&, emu_object<std::uint64_t> rundown_ref)
		{
			if (!rundown_ref)
				return;

			rundown_ref.write(0);

			THREAD_LOG_INFO("ExInitializeRundownProtection(0x{:X})", rundown_ref.address());
		});

	state.redirect(mod, "ExAcquireRundownProtection",
		[](vcpu&, emu_object<std::uint64_t> rundown_ref) -> bool
		{
			if (!rundown_ref)
				return false;

			rundown_ref.write(rundown_ref.read() + 2);

			THREAD_LOG_INFO("ExAcquireRundownProtection(0x{:X}) -> true", rundown_ref.address());

			return true;
		});

	state.redirect(mod, "ExReleaseRundownProtection",
		[](vcpu&, emu_object<std::uint64_t> rundown_ref)
		{
			if (!rundown_ref)
				return;

			const auto count = rundown_ref.read();
			rundown_ref.write(count >= 2 ? count - 2 : 0);

			THREAD_LOG_INFO("ExReleaseRundownProtection(0x{:X})", rundown_ref.address());
		});

	state.redirect(mod, "ExAcquireRundownProtectionCacheAwareEx",
		[](vcpu&, const addr_t rundown_ref, const std::uint32_t count) -> bool
		{
			THREAD_LOG_INFO("ExAcquireRundownProtectionCacheAwareEx(0x{:X}, {}) -> true",
				rundown_ref, count);

			return true;
		});

	state.redirect(mod, "ExReleaseRundownProtectionCacheAwareEx",
		[](vcpu&, const addr_t rundown_ref, const std::uint32_t count)
		{
			THREAD_LOG_INFO("ExReleaseRundownProtectionCacheAwareEx(0x{:X}, {})",
				rundown_ref, count);
		});

	state.redirect(mod, "ExInitializePushLock",
		[](vcpu&, emu_object<std::uint64_t> push_lock)
		{
			if (!push_lock)
				return;

			push_lock.write(0);

			THREAD_LOG_INFO("ExInitializePushLock(lock=0x{:X})", push_lock.address());
		});

	state.redirect(mod, "ExInitializeAutoExpandPushLock",
		[](vcpu&, emu_object<std::uint64_t> push_lock, const std::uint32_t flags)
		{
			if (!push_lock)
				return;

			push_lock.write(0);

			THREAD_LOG_INFO("ExInitializeAutoExpandPushLock(lock=0x{:X}, flags=0x{:X})",
				push_lock.address(), flags);
		});

	state.redirect(mod, "ExAcquirePushLockExclusiveEx",
		[push_lock_waiters](vcpu& cpu, emu_object<std::uint64_t> push_lock,
			const std::uint32_t flags)
		{
			if (push_lock)
				take_push_lock(push_lock, cpu, flags, false,
					"ExAcquirePushLockExclusiveEx", *push_lock_waiters);
		});

	state.redirect(mod, "ExTryAcquirePushLockExclusiveEx",
		[](vcpu&, emu_object<std::uint64_t> push_lock, const std::uint32_t flags) -> bool
		{
			if (!push_lock)
				return false;

			if (flags & ~push_lock_known_flags)
				THREAD_LOG_ERR("ExTryAcquirePushLockExclusiveEx: flags 0x{:X} are not a "
					"push lock's", flags);

			const auto value = push_lock.read();

			if (value & push_lock_locked)
			{
				THREAD_LOG_INFO("ExTryAcquirePushLockExclusiveEx(lock=0x{:X}, flags=0x{:X}) -> false",
					push_lock.address(), flags);
				return false;
			}

			const auto taken = value | push_lock_locked;
			push_lock.write(taken);

			THREAD_LOG_INFO("ExTryAcquirePushLockExclusiveEx(lock=0x{:X}, flags=0x{:X}) -> true",
				push_lock.address(), flags);
			return true;
		});

	state.redirect(mod, "ExAcquirePushLockSharedEx",
		[push_lock_waiters](vcpu& cpu, emu_object<std::uint64_t> push_lock,
			const std::uint32_t flags)
		{
			if (push_lock)
				take_push_lock(push_lock, cpu, flags, true,
					"ExAcquirePushLockSharedEx", *push_lock_waiters);
		});

	auto release_push_lock = [st, push_lock_waiters](vcpu& cpu,
		emu_object<std::uint64_t> push_lock, const std::uint32_t flags,
		const std::string_view who)
	{
		if (push_lock)
			give_push_lock(push_lock, cpu, flags, who, *st, *push_lock_waiters);
	};

	state.redirect(mod, "ExReleasePushLockEx",
		[release_push_lock](vcpu& cpu, emu_object<std::uint64_t> push_lock,
			const std::uint32_t flags)
		{
			release_push_lock(cpu, push_lock, flags, "ExReleasePushLockEx");
		});

	state.redirect(mod, "ExReleasePushLockExclusiveEx",
		[release_push_lock](vcpu& cpu, emu_object<std::uint64_t> push_lock,
			const std::uint32_t flags)
		{
			release_push_lock(cpu, push_lock, flags, "ExReleasePushLockExclusiveEx");
		});

	state.redirect(mod, "ExReleasePushLockSharedEx",
		[release_push_lock](vcpu& cpu, emu_object<std::uint64_t> push_lock,
			const std::uint32_t flags)
		{
			release_push_lock(cpu, push_lock, flags, "ExReleasePushLockSharedEx");
		});

	state.redirect(mod, "ExInitializeResourceLite",
		[](vcpu&, emu_object<_ERESOURCE> resource) -> NTSTATUS
		{
			if (!resource)
				return STATUS_INVALID_PARAMETER;

			resource.write(_ERESOURCE{});

			const auto head = resource.field(&_ERESOURCE::SystemResourcesList).address();
			resource.field(&_ERESOURCE::SystemResourcesList).write(guest_links(head, head));

			THREAD_LOG_INFO("ExInitializeResourceLite(resource=0x{:X})", resource.address());

			return STATUS_SUCCESS;
		});

	
	
	state.redirect(mod, "ExInitializeFastResource",
		[](vcpu&, emu_object<_ERESOURCE> resource, const std::uint32_t flags)
		{
			if (!resource)
				return;

			resource.write(_ERESOURCE{});

			const auto head = resource.field(&_ERESOURCE::SystemResourcesList).address();
			resource.field(&_ERESOURCE::SystemResourcesList).write(guest_links(head, head));

			THREAD_LOG_INFO("ExInitializeFastResource(resource=0x{:X}, flags=0x{:X})",
				resource.address(), flags);
		});

	state.redirect(mod, "ExAcquireFastResourceExclusive",
		[resource_waiters](vcpu& cpu, emu_object<_ERESOURCE> resource,
			const std::uint8_t wait) -> bool
		{
			return resource
				&& take_resource(resource, cpu, true, wait,
					"ExAcquireFastResourceExclusive", *resource_waiters);
		});

	state.redirect(mod, "ExAcquireFastResourceShared",
		[resource_waiters](vcpu& cpu, emu_object<_ERESOURCE> resource,
			const std::uint8_t wait) -> bool
		{
			return resource
				&& take_resource(resource, cpu, false, wait,
					"ExAcquireFastResourceShared", *resource_waiters);
		});

	state.redirect(mod, "ExReleaseFastResource",
		[](vcpu&, emu_object<_ERESOURCE> resource)
		{
			THREAD_LOG_INFO("ExReleaseFastResource(resource=0x{:X})", resource.address());
		});

	state.redirect(mod, "ExSizeOfRundownProtectionCacheAware", [](vcpu&) -> std::uint32_t
	{
		return static_cast<std::uint32_t>(sizeof(_EX_RUNDOWN_REF_CACHE_AWARE));
	});

	state.redirect(mod, "ExAcquireResourceExclusiveLite",
		[resource_waiters](vcpu& cpu, emu_object<_ERESOURCE> resource,
			const std::uint8_t wait) -> bool
		{
			return resource
				&& take_resource(resource, cpu, true, wait,
					"ExAcquireResourceExclusiveLite", *resource_waiters);
		});

	state.redirect(mod, "ExAcquireResourceSharedLite",
		[resource_waiters](vcpu& cpu, emu_object<_ERESOURCE> resource,
			const std::uint8_t wait) -> bool
		{
			return resource
				&& take_resource(resource, cpu, false, wait,
					"ExAcquireResourceSharedLite", *resource_waiters);
		});

	auto release_resource = [st, resource_waiters](vcpu& cpu, emu_object<_ERESOURCE> resource,
		const std::string_view who)
	{
		if (!resource)
			return;

		const auto count = owner_count(resource);
		const auto entries = resource.field(&_ERESOURCE::ActiveEntries).read();

		if (!count || !entries)
		{
			THREAD_LOG_ERR("{}: 0x{:X} is not held", who, resource.address());
			return;
		}

		if (count > 1)
		{
			set_owner(resource, resource.field(&_ERESOURCE::OwnerEntry)
				.field(&_OWNER_ENTRY::OwnerThread).read(), count - 1);

			THREAD_LOG_INFO("{}(resource=0x{:X}): {} recursive holds left",
				who, resource.address(), count - 1);

			return;
		}

		addr_t waiter_thread = 0;
		addr_t waiter_event = 0;
		bool waiter_exclusive = true;
		{
			std::scoped_lock lock(resource_waiters->mtx);
			auto it = resource_waiters->waiters.find(resource.address());

			if (it != resource_waiters->waiters.end() && it->second.thread)
			{
				waiter_thread = it->second.thread;
				waiter_event = it->second.event;
				waiter_exclusive = it->second.exclusive;
				it->second.thread = 0;
			}
		}

		if (waiter_thread && waiter_event)
		{
			set_owner(resource, waiter_thread, 1);
			resource.field(&_ERESOURCE::Flag).write(static_cast<std::uint16_t>(
				waiter_exclusive
					? (resource.field(&_ERESOURCE::Flag).read() | resource_owned_exclusive)
					: (resource.field(&_ERESOURCE::Flag).read() & ~resource_owned_exclusive)));
			resource.field(&_ERESOURCE::ActiveEntries).write(1);
			resource.field(&_ERESOURCE::ActiveCount).write(1);

			auto& space = *cpu.curr_addr_space();
			win::set_state_at(space, waiter_event, 1);
			st->sys_proc->wake_waiters(space, waiter_event);

			THREAD_LOG_INFO("{}(resource=0x{:X}): handed to waiting thread 0x{:X}",
				who, resource.address(), waiter_thread);
			return;
		}

		set_owner(resource, 0, 0);
		resource.field(&_ERESOURCE::ActiveEntries).write(entries - 1);
		resource.field(&_ERESOURCE::Flag).write(static_cast<std::uint16_t>(
			resource.field(&_ERESOURCE::Flag).read() & ~resource_owned_exclusive));

		if (entries == 1)
			resource.field(&_ERESOURCE::ActiveCount).write(0);

		THREAD_LOG_INFO("{}(resource=0x{:X}): {} owners left",
			who, resource.address(), entries - 1);
	};

	state.redirect(mod, "ExReleaseResourceLite",
		[release_resource](vcpu& cpu, emu_object<_ERESOURCE> resource)
		{
			release_resource(cpu, resource, "ExReleaseResourceLite");
		});

	state.redirect(mod, "ExDeleteResourceLite",
		[](vcpu&, emu_object<_ERESOURCE> resource) -> NTSTATUS
		{
			if (!resource)
				return STATUS_INVALID_PARAMETER;

			if (resource.field(&_ERESOURCE::ActiveEntries).read())
				THREAD_LOG_ERR("ExDeleteResourceLite: 0x{:X} is still held", resource.address());

			resource.write(_ERESOURCE{});

			THREAD_LOG_INFO("ExDeleteResourceLite(resource=0x{:X})", resource.address());

			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "ExWaitForRundownProtectionRelease", [](vcpu&, win::rundown_ref run_ref)
	{
		if (!run_ref)
			return;

		if (const auto held = win::rundown_references(run_ref))
			THREAD_LOG_ERR("ExWaitForRundownProtectionRelease: 0x{:X} has {} references and "
				"nothing here can wait", run_ref.address(), held);

		win::begin_rundown(run_ref);

		THREAD_LOG_INFO("ExWaitForRundownProtectionRelease(0x{:X}): running down",
			run_ref.address());
	});

	state.redirect(mod, "ExAllocateCacheAwareRundownProtection",
		[st](vcpu& cpu, [[maybe_unused]] const std::uint32_t pool_type,
			const std::uint32_t pool_tag) -> addr_t
		{
			const auto processors = static_cast<std::uint32_t>(cpu.emu()->cpus().size());
			const auto stride = processors > 1
				? largest_cache_line : static_cast<std::uint32_t>(sizeof(_EX_RUNDOWN_REF));

			const auto header = st->pool.allocate(
				sizeof(_EX_RUNDOWN_REF_CACHE_AWARE), pool_tag, true);

			
			const auto pool_to_free = header
				? st->pool.allocate(stride * (processors + 1ull), pool_tag, true) : 0;

			if (!header || !pool_to_free)
			{
				if (header)
					st->pool.free(header);

				THREAD_LOG_ERR("ExAllocateCacheAwareRundownProtection: out of pool for {} "
					"processor(s) (tag '{}')", processors, pool_tag_name(pool_tag));

				return 0;
			}

			emu_object<_EX_RUNDOWN_REF_CACHE_AWARE> run_ref(*cpu.curr_addr_space(), header);

			_EX_RUNDOWN_REF_CACHE_AWARE out{};
			out.RunRefs = guest_ptr<_EX_RUNDOWN_REF>((pool_to_free + stride - 1) & ~(stride - 1ull));
			out.PoolToFree = guest_ptr<void>(pool_to_free);
			out.RunRefSize = stride;
			out.Number = processors;

			run_ref.write(out);

			THREAD_LOG_INFO("ExAllocateCacheAwareRundownProtection(pool_type=0x{:X}, tag='{}') -> "
				"0x{:X} ({} x {} bytes at 0x{:X})", pool_type, pool_tag_name(pool_tag), header,
				processors, stride, guest_va(out.RunRefs));

			return header;
		});

	state.redirect(mod, "ExFreeCacheAwareRundownProtection",
		[st](vcpu&, emu_object<_EX_RUNDOWN_REF_CACHE_AWARE> cache_aware)
		{
			if (!cache_aware)
				return;

			const auto free_block = [st](const addr_t block)
			{
				if (block && !st->pool.free(block))
					THREAD_LOG_ERR("ExFreeCacheAwareRundownProtection: 0x{:X} is not a live "
						"pool allocation", block);
			};

			const auto refs = guest_va(cache_aware
				.field(&_EX_RUNDOWN_REF_CACHE_AWARE::PoolToFree).read());

			free_block(refs);
			free_block(cache_aware.address());

			THREAD_LOG_INFO("ExFreeCacheAwareRundownProtection(0x{:X}): run refs at 0x{:X}",
				cache_aware.address(), refs);
		});

	state.redirect(mod, "ExWaitForRundownProtectionReleaseCacheAware",
		[](vcpu& cpu, emu_object<_EX_RUNDOWN_REF_CACHE_AWARE> cache_aware)
		{
			if (!cache_aware)
				return;

			const auto entry = cache_aware.read();
			const auto refs = guest_va(entry.RunRefs);

			if (!refs)
			{
				THREAD_LOG_ERR("ExWaitForRundownProtectionReleaseCacheAware: 0x{:X} has no "
					"run refs", cache_aware.address());
				return;
			}

			std::uint64_t held = 0;

			for (std::uint32_t i = 0; i < entry.Number; ++i)
			{
				const win::rundown_ref run_ref(*cpu.curr_addr_space(),
					refs + static_cast<std::uint64_t>(entry.RunRefSize) * i);

				held += win::rundown_references(run_ref);
				win::begin_rundown(run_ref);
			}

			if (held)
				THREAD_LOG_ERR("ExWaitForRundownProtectionReleaseCacheAware: 0x{:X} has {} "
					"references and nothing here can wait", cache_aware.address(), held);

			THREAD_LOG_INFO("ExWaitForRundownProtectionReleaseCacheAware(0x{:X}): {} run refs "
				"running down", cache_aware.address(), entry.Number);
		});

	state.redirect(mod, "ExDeleteFastResource",
		[](vcpu&, emu_object<_ERESOURCE> resource)
		{
			THREAD_LOG_INFO("ExDeleteFastResource(0x{:X})", resource.address());
		});

	state.redirect(mod, "ExEnterCriticalRegionAndAcquireResourceExclusive",
		[resource_waiters](vcpu& cpu, emu_object<_ERESOURCE> resource) -> bool
		{
			return resource
				&& take_resource(resource, cpu, true, 0,
					"ExEnterCriticalRegionAndAcquireResourceExclusive", *resource_waiters);
		});

	state.redirect(mod, "ExReleaseResourceAndLeaveCriticalRegion",
		[release_resource](vcpu& cpu, emu_object<_ERESOURCE> resource)
		{
			THREAD_LOG_INFO("ExReleaseResourceAndLeaveCriticalRegion(resource=0x{:X})",
				resource.address());
			release_resource(cpu, resource, "ExReleaseResourceAndLeaveCriticalRegion");
		});

	
	state.redirect(mod, "ExInterlockedInsertTailList",
		[](vcpu& cpu, const addr_t head, const addr_t entry, const addr_t lock_addr) -> addr_t
		{
			if (!head || !entry)
				return 0;

			auto& space = *cpu.curr_addr_space();
			const auto old_tail = space.read_mem<std::uint64_t>(head + 8);

			space.write_mem<std::uint64_t>(entry, head);
			space.write_mem<std::uint64_t>(entry + 8, old_tail);
			space.write_mem<std::uint64_t>(old_tail, entry);
			space.write_mem<std::uint64_t>(head + 8, entry);

			THREAD_LOG_INFO("ExInterlockedInsertTailList(head=0x{:X}, entry=0x{:X}) -> old tail "
				"0x{:X}", head, entry, old_tail);
			(void)lock_addr;
			return old_tail;
		});

	state.redirect(mod, "ExInterlockedInsertHeadList",
		[](vcpu& cpu, const addr_t head, const addr_t entry, const addr_t lock_addr) -> addr_t
		{
			if (!head || !entry)
				return 0;

			auto& space = *cpu.curr_addr_space();
			const auto old_first = space.read_mem<std::uint64_t>(head);

			space.write_mem<std::uint64_t>(entry, old_first);
			space.write_mem<std::uint64_t>(entry + 8, head);
			space.write_mem<std::uint64_t>(old_first + 8, entry);
			space.write_mem<std::uint64_t>(head, entry);

			THREAD_LOG_INFO("ExInterlockedInsertHeadList(head=0x{:X}, entry=0x{:X}) -> old head "
				"0x{:X}", head, entry, old_first);
			(void)lock_addr;
			return old_first;
		});

	state.redirect(mod, "ExInterlockedRemoveHeadList",
		[](vcpu& cpu, const addr_t head, const addr_t lock_addr) -> addr_t
		{
			if (!head)
				return 0;

			auto& space = *cpu.curr_addr_space();
			const auto first = space.read_mem<std::uint64_t>(head);

			if (first == head || !first)
			{
				THREAD_LOG_INFO("ExInterlockedRemoveHeadList(head=0x{:X}) -> empty", head);
				return 0;
			}

			const auto next = space.read_mem<std::uint64_t>(first);
			space.write_mem<std::uint64_t>(head, next);
			space.write_mem<std::uint64_t>(next + 8, head);

			THREAD_LOG_INFO("ExInterlockedRemoveHeadList(head=0x{:X}) -> 0x{:X}", head, first);
			(void)lock_addr;
			return first;
		});

	state.redirect(mod, "ExRundownCompleted",
		[](vcpu&, const addr_t rundown_ref)
		{
			THREAD_LOG_INFO("ExRundownCompleted(0x{:X})", rundown_ref);
		});
}
