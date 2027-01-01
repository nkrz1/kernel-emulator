#include "fltmgr.hpp"
#include "../win_kernel.hpp"
#include "../objects.hpp"
#include "../pool.hpp"
#include "../status.hpp"
#include "../string.hpp"
#include "../types.hpp"
#include "../../../util/log.hpp"
#include "../../../util/string.hpp"
#include <string_view>

namespace
{

struct filter_host final : win_object
{
	addr_t driver_object = 0;
	bool filtering = false;
};

struct port_host final : win_object
{
	addr_t filter = 0;
	addr_t connect_notify = 0;
	addr_t disconnect_notify = 0;
	addr_t message_notify = 0;
};


#pragma pack(push, 8)
struct flt_file_name_information_t
{
	std::uint16_t  size;
	std::uint16_t  name_length;
	std::uint32_t  format;
	addr_t         next_extension;
	_UNICODE_STRING name;
	_UNICODE_STRING volume;
	_UNICODE_STRING share;
	_UNICODE_STRING extension;
	_UNICODE_STRING stream;
	_UNICODE_STRING final_component;
	_UNICODE_STRING parent_dir;
};
#pragma pack(pop)


constexpr std::size_t filter_body_size = 0x100;
constexpr std::size_t port_body_size = 0x100;
constexpr std::size_t security_descriptor_size = 0x40;

addr_t create_opaque(win_kernel_state& state, const std::size_t size,
	std::shared_ptr<win_object> host)
{
	const std::vector<std::uint8_t> body(size, 0);

	return state.objs.create_object(0, body.data(), body.size(), std::move(host),
		prot_rw | prot_supervisor);
}

}


void modules::register_fltmgr(win_kernel_state& state, proc_module& mod)
{
	auto* st = &state;

	auto push_lock = [](vcpu&, const addr_t push_lock_address)
	{
		THREAD_LOG_INFO("FltPushLock(0x{:X})", push_lock_address);
	};

	state.redirect(mod, "FltAcquirePushLockExclusive", push_lock);
	state.redirect(mod, "FltAcquirePushLockShared", push_lock);
	state.redirect(mod, "FltReleasePushLock", push_lock);
	state.redirect(mod, "FltInitializePushLock",
		[](vcpu&, const addr_t push_lock_address)
		{
			THREAD_LOG_INFO("FltInitializePushLock(0x{:X})", push_lock_address);
		});

	state.redirect(mod, "FltDeletePushLock",
		[](vcpu&, const addr_t push_lock_address)
		{
			THREAD_LOG_INFO("FltDeletePushLock(0x{:X})", push_lock_address);
		});

	state.redirect(mod, "FltAcquirePushLockExclusiveEx",
		[push_lock](vcpu& cpu, const addr_t push_lock_address, const std::uint32_t flags)
		{
			(void)flags;
			push_lock(cpu, push_lock_address);
		});

	state.redirect(mod, "FltAcquirePushLockSharedEx",
		[push_lock](vcpu& cpu, const addr_t push_lock_address, const std::uint32_t flags)
		{
			(void)flags;
			push_lock(cpu, push_lock_address);
		});

	state.redirect(mod, "FltReleasePushLockEx",
		[push_lock](vcpu& cpu, const addr_t push_lock_address, const std::uint32_t flags)
		{
			(void)flags;
			push_lock(cpu, push_lock_address);
		});

	auto* m = &mod;
	state.redirect(mod, "FltGetRoutineAddress",
		[m](vcpu& cpu, const addr_t routine_name) -> addr_t
		{
			if (!routine_name)
				return 0;

			auto& space = *cpu.curr_addr_space();
			std::string name;

			try
			{
				std::vector<std::uint8_t> raw(128, 0);
				space.read_mem(routine_name, raw.data(), raw.size());

				const bool looks_ansi = raw[0] >= 0x20 && raw[0] < 0x7F
					&& raw.size() > 1 && std::isprint(static_cast<unsigned char>(raw[1]));

				if (looks_ansi)
				{
					const auto nul = std::find(raw.begin(), raw.end(), 0);
					name.assign(reinterpret_cast<const char*>(raw.data()),
						static_cast<std::size_t>(nul - raw.begin()));
				}
				else
				{
					name = narrow_wstring(win::read_unicode_string(
						emu_object<_UNICODE_STRING>(space, routine_name)));
				}
			}
			catch (const std::exception&)
			{
				THREAD_LOG_WARN("FltGetRoutineAddress(0x{:X}): the name cannot be read",
					routine_name);
				return 0;
			}

			const auto addr = m->find_export(name);

			if (!addr)
				THREAD_LOG_WARN("FltGetRoutineAddress('{}'): not exported by {}", name, m->name);
			else
				THREAD_LOG_INFO("FltGetRoutineAddress('{}') -> 0x{:X}", name, *addr);

			return addr.value_or(0);
		});

	state.redirect(mod, "FltAllocateGenericWorkItem",
		[st](vcpu&, const addr_t filter, const addr_t port, const std::uint32_t pool_type) -> addr_t
		{
			const auto item = st->pool.allocate(0x60, pool_tag("FltW"), true);
			THREAD_LOG_INFO("FltAllocateGenericWorkItem(filter=0x{:X}, port=0x{:X}, pool=0x{:X}) -> 0x{:X}",
				filter, port, pool_type, item);
			return item;
		});

	state.redirect(mod, "FltFreeGenericWorkItem",
		[st](vcpu&, const addr_t item)
		{
			THREAD_LOG_INFO("FltFreeGenericWorkItem(0x{:X})", item);
			st->pool.free(item);
		});

	state.redirect(mod, "FltInitExtraCreateParameterLookasideList",
		[](vcpu& cpu, const addr_t lookaside, const std::uint32_t flags,
			const std::uint64_t size, const std::uint32_t tag)
		{
			THREAD_LOG_INFO("FltInitExtraCreateParameterLookasideList(0x{:X}, flags=0x{:X}, "
				"size={}, tag='{}')", lookaside, flags, size, pool_tag_name(tag));

			if (lookaside)
			{
				const std::vector<std::uint8_t> zeros(0x60, 0);
				cpu.curr_addr_space()->write_mem(lookaside, zeros.data(), zeros.size());
			}
		});

	state.redirect(mod, "FltRegisterFilter",
		[st](vcpu& cpu, const addr_t driver_object, emu_object<void> registration,
			emu_object<addr_t> ret_filter) -> NTSTATUS
		{
			if (!ret_filter || !registration)
				return STATUS_INVALID_PARAMETER;

			
			auto& space = *cpu.curr_addr_space();
			const auto size = space.read_mem<std::uint16_t>(registration.address());
			const auto version = space.read_mem<std::uint16_t>(registration.address() + 2);

			auto host = std::make_shared<filter_host>();
			host->driver_object = driver_object;

			const auto addr = create_opaque(*st, filter_body_size, std::move(host));

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			ret_filter.write(addr);

			THREAD_LOG_INFO("FltRegisterFilter(driver=0x{:X}, registration=0x{:X}, size={}, "
				"version={}) -> filter=0x{:X}",
				driver_object, registration.address(), size, version, addr);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "FltStartFiltering", [st](vcpu&, const addr_t filter) -> NTSTATUS
	{
		const auto host = st->objs.get_object<filter_host>(filter);

		if (!host)
		{
			THREAD_LOG_WARN("FltStartFiltering: 0x{:X} is not a filter", filter);
			return STATUS_INVALID_PARAMETER;
		}

		host->filtering = true;

		THREAD_LOG_WARN("FltStartFiltering(0x{:X}): the filter is attached, and nothing here "
			"sends it an operation to filter", filter);

		return STATUS_SUCCESS;
	});

	state.redirect(mod, "FltUnregisterFilter", [st](vcpu&, const addr_t filter)
	{
		const auto host = st->objs.get_object<filter_host>(filter);

		if (host)
			host->filtering = false;

		THREAD_LOG_INFO("FltUnregisterFilter(0x{:X})", filter);

		st->objs.dereference_object(filter);
	});

	
	state.redirect(mod, "FltBuildDefaultSecurityDescriptor",
		[st](vcpu&, emu_object<addr_t> security_descriptor,
			const std::uint32_t desired_access) -> NTSTATUS
		{
			if (!security_descriptor)
				return STATUS_INVALID_PARAMETER;

			const auto addr = st->pool.allocate(security_descriptor_size,
				pool_tag("FltS"), true);

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			security_descriptor.write(addr);

			THREAD_LOG_INFO("FltBuildDefaultSecurityDescriptor(access=0x{:X}) -> 0x{:X}",
				desired_access, addr);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "FltFreeSecurityDescriptor",
		[st](vcpu&, const addr_t security_descriptor)
		{
			const auto freed = st->pool.free(security_descriptor);

			if (!freed)
			{
				THREAD_LOG_ERR("FltFreeSecurityDescriptor: 0x{:X} was not allocated here",
					security_descriptor);
				return;
			}

			THREAD_LOG_INFO("FltFreeSecurityDescriptor(0x{:X})", security_descriptor);
		});

	
	state.redirect(mod, "FltCreateCommunicationPort",
		[st](vcpu& cpu, const addr_t filter, emu_object<addr_t> server_port,
			emu_object<_OBJECT_ATTRIBUTES> object_attributes, const addr_t server_port_cookie,
			const addr_t connect_notify_callback, const addr_t disconnect_notify_callback,
			const addr_t message_notify_callback,
			const std::int32_t max_connections) -> NTSTATUS
		{
			if (!server_port)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();

			const emu_object<_UNICODE_STRING> name_obj(space, object_attributes
				? guest_va(object_attributes.field(&_OBJECT_ATTRIBUTES::ObjectName).read())
				: 0);

			auto host = std::make_shared<port_host>();
			host->filter = filter;
			host->connect_notify = connect_notify_callback;
			host->disconnect_notify = disconnect_notify_callback;
			host->message_notify = message_notify_callback;

			const auto addr = create_opaque(*st, port_body_size, std::move(host));

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			server_port.write(addr);

			THREAD_LOG_WARN("FltCreateCommunicationPort(filter=0x{:X}, '{}', cookie=0x{:X}, "
				"connect=0x{:X}, disconnect=0x{:X}, message=0x{:X}, max={}) -> 0x{:X}: "
				"nothing here connects to a port",
				filter, narrow_wstring(win::read_unicode_string(name_obj)), server_port_cookie,
				connect_notify_callback, disconnect_notify_callback, message_notify_callback,
				max_connections, addr);

			return STATUS_SUCCESS;
		});

	auto close_port = [st](vcpu&, const addr_t port)
	{
		THREAD_LOG_INFO("FltCloseCommunicationPort(0x{:X})", port);
		st->objs.dereference_object(port);
	};

	state.redirect(mod, "FltCloseCommunicationPort", close_port);
	state.redirect(mod, "FltCloseClientPort",
		[](vcpu&, const addr_t filter, emu_object<addr_t> client_port)
		{
			THREAD_LOG_INFO("FltCloseClientPort(filter=0x{:X}, port=0x{:X})",
				filter, client_port.address());

			if (client_port)
				client_port.write(0);
		});

	state.redirect(mod, "FltGetFileNameInformationUnsafe",
		[st](vcpu& cpu, const addr_t file_object, const addr_t instance,
			const std::uint32_t name_options, emu_object<addr_t> file_name_information) -> NTSTATUS
		{
			if (!file_name_information)
				return STATUS_INVALID_PARAMETER;

			const auto host = st->objs.get_object<file_host>(file_object);

			if (!host)
			{
				THREAD_LOG_WARN("FltGetFileNameInformationUnsafe: 0x{:X} is not a file object",
					file_object);
				return STATUS_INVALID_PARAMETER;
			}

			const auto wide = widen_string(host->path);
			const auto bytes = static_cast<std::uint16_t>(wide.size() * sizeof(char16_t));
			const auto size = sizeof(flt_file_name_information_t) + bytes;

			const auto addr = st->pool.allocate(size, pool_tag("FltN"), true);

			if (!addr)
				return STATUS_INSUFFICIENT_RESOURCES;

			const auto buffer = addr + sizeof(flt_file_name_information_t);

			flt_file_name_information_t info{};
			info.size = static_cast<std::uint16_t>(size);
			info.name_length = bytes;
			info.format = name_options;
			info.name.Length = bytes;
			info.name.MaximumLength = bytes;
			info.name.Buffer = guest_ptr<char16_t>(buffer);

			auto& space = *cpu.curr_addr_space();
			emu_object<flt_file_name_information_t>(space, addr).write(info);
			space.write_mem(buffer, wide.data(), bytes);

			file_name_information.write(addr);

			THREAD_LOG_INFO("FltGetFileNameInformationUnsafe(0x{:X}, instance=0x{:X}, "
				"options=0x{:X}) -> '{}' at 0x{:X}",
				file_object, instance, name_options, host->path, addr);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "FltReleaseFileNameInformation",
		[st](vcpu&, const addr_t file_name_information)
		{
			const auto freed = st->pool.free(file_name_information);

			if (!freed)
			{
				THREAD_LOG_ERR("FltReleaseFileNameInformation: 0x{:X} was not allocated here",
					file_name_information);
				return;
			}

			THREAD_LOG_INFO("FltReleaseFileNameInformation(0x{:X})", file_name_information);
		});

	state.redirect(mod, "FltParseFileName",
		[](vcpu&, const addr_t file_name, const addr_t extension, const addr_t stream,
			const addr_t final_component) -> NTSTATUS
		{
			THREAD_LOG_INFO("FltParseFileName(name=0x{:X}, ext=0x{:X}, stream=0x{:X}, final=0x{:X}) "
				"-> accepted without parsing", file_name, extension, stream, final_component);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "FltParseFileNameInformation",
		[](vcpu& cpu, emu_object<flt_file_name_information_t> file_name_information) -> NTSTATUS
		{
			if (!file_name_information)
				return STATUS_INVALID_PARAMETER;

			auto info = file_name_information.read();
			auto& space = *cpu.curr_addr_space();

			const auto buffer = guest_va(info.name.Buffer);
			const auto chars = info.name.Length / sizeof(char16_t);

			if (!buffer || !chars)
				return STATUS_INVALID_PARAMETER;

			std::u16string path(chars, u'\0');
			space.read_mem(buffer, path.data(), info.name.Length);

			const auto slash = path.find_last_of(u"\\/");
			const auto component_at = slash == std::u16string::npos ? 0 : slash + 1;

			const auto counted = [&](const std::size_t at, const std::size_t count)
			{
				const auto bytes = static_cast<std::uint16_t>(count * sizeof(char16_t));

				return _UNICODE_STRING{
					.Length = bytes,
					.MaximumLength = bytes,
					.Buffer = guest_ptr<char16_t>(buffer + at * sizeof(char16_t)),
				};
			};

			info.parent_dir = counted(0, component_at);
			info.final_component = counted(component_at, chars - component_at);

			const auto dot = path.find_last_of(u'.');

			if (dot != std::u16string::npos && dot > component_at)
				info.extension = counted(dot + 1, chars - dot - 1);

			file_name_information.write(info);

			THREAD_LOG_INFO("FltParseFileNameInformation('{}'): component '{}'",
				narrow_wstring(path), narrow_wstring(path.substr(component_at)));

			return STATUS_SUCCESS;
		});
}
