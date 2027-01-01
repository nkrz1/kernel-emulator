#include "nt_string_ops.hpp"
#include "../win_kernel.hpp"
#include "../pool.hpp"
#include "../status.hpp"
#include "../string.hpp"
#include "../types.hpp"
#include "../../../util/log.hpp"
#include <algorithm>
#include <cstring>
#include <vector>

namespace
{


constexpr std::uint32_t string_pool_tag = 0x67727453;


constexpr std::size_t max_counted_string_bytes = 0xFFFF;

}


void modules::register_ntoskrnl_string_ops(win_kernel_state& state, proc_module& mod)
{
	auto* st = &state;

	state.redirect(mod, "RtlInitUnicodeString",
		[](vcpu& cpu, emu_object<_UNICODE_STRING> destination, const addr_t source)
		{
			if (!destination)
				return;

			auto& space = *cpu.curr_addr_space();

			_UNICODE_STRING out{};
			out.Buffer = guest_ptr<char16_t>(source);

			if (source)
			{
				const auto s = guest::read_wstring(space, source);
				out.Length = static_cast<unsigned short>(s.size() * sizeof(char16_t));
				out.MaximumLength = static_cast<unsigned short>(out.Length + sizeof(char16_t));
			}

			destination.write(out);

			THREAD_LOG_INFO("RtlInitUnicodeString(dest=0x{:X}, src=0x{:X}): len={}",
				destination.address(), source, out.Length);
		});

	state.redirect(mod, "RtlInitAnsiString",
		[](vcpu& cpu, emu_object<_STRING> destination, const addr_t source)
		{
			if (!destination)
				return;

			auto& space = *cpu.curr_addr_space();

			_STRING out{};
			out.Buffer = guest_ptr<char>(source);

			if (source)
			{
				const auto s = guest::read_string(space, source);
				out.Length = static_cast<unsigned short>(s.size());
				out.MaximumLength = static_cast<unsigned short>(out.Length + 1);
			}

			destination.write(out);

			THREAD_LOG_INFO("RtlInitAnsiString(dest=0x{:X}, src=0x{:X}): len={}",
				destination.address(), source, out.Length);
		});

	state.redirect(mod, "RtlCompareUnicodeString",
		[](vcpu&, emu_object<_UNICODE_STRING> string1, emu_object<_UNICODE_STRING> string2,
			const std::uint8_t case_insensitive) -> std::int32_t
		{
			const auto a = win::read_unicode_string(string1);
			const auto b = win::read_unicode_string(string2);
			const auto r = win::compare_unicode(a, b, case_insensitive != 0);

			THREAD_LOG_INFO("RtlCompareUnicodeString('{}', '{}', ci={}) -> {}",
				narrow_wstring(a), narrow_wstring(b), case_insensitive, r);

			return r;
		});

	state.redirect(mod, "RtlEqualUnicodeString",
		[](vcpu&, emu_object<_UNICODE_STRING> string1, emu_object<_UNICODE_STRING> string2,
			const std::uint8_t case_insensitive) -> bool
		{
			const auto a = win::read_unicode_string(string1);
			const auto b = win::read_unicode_string(string2);
			const bool eq = a.size() == b.size()
				&& win::compare_unicode(a, b, case_insensitive != 0) == 0;

			THREAD_LOG_INFO("RtlEqualUnicodeString('{}', '{}', ci={}) -> {}",
				narrow_wstring(a), narrow_wstring(b), case_insensitive, eq);

			return eq;
		});

	state.redirect(mod, "RtlPrefixUnicodeString",
		[](vcpu&, emu_object<_UNICODE_STRING> prefix, emu_object<_UNICODE_STRING> string,
			const std::uint8_t case_insensitive) -> bool
		{
			const auto a = win::read_unicode_string(prefix);
			const auto b = win::read_unicode_string(string);

			const bool is_prefix = a.size() <= b.size()
				&& win::compare_unicode(a, std::u16string_view(b).substr(0, a.size()),
					case_insensitive != 0) == 0;

			THREAD_LOG_INFO("RtlPrefixUnicodeString('{}', '{}', ci={}) -> {}",
				narrow_wstring(a), narrow_wstring(b), case_insensitive, is_prefix);

			return is_prefix;
		});

	state.redirect(mod, "RtlCompareString",
		[](vcpu&, emu_object<_STRING> string1, emu_object<_STRING> string2,
			const std::uint8_t case_insensitive) -> std::int32_t
		{
			const auto a = win::read_ansi_string(string1);
			const auto b = win::read_ansi_string(string2);

			const auto r = case_insensitive
				? compare_ascii_nocase(a.c_str(), b.c_str(), std::min(a.size(), b.size()))
				: a.compare(b);

			const auto result = (r != 0)
				? r
				: static_cast<std::int32_t>(a.size()) - static_cast<std::int32_t>(b.size());

			THREAD_LOG_INFO("RtlCompareString('{}', '{}', ci={}) -> {}",
				a, b, case_insensitive, result);

			return result;
		});

	state.redirect(mod, "RtlCompareMemory",
		[](vcpu& cpu, const addr_t source1, const addr_t source2,
			const std::uint64_t length) -> std::uint64_t
		{
			auto& space = *cpu.curr_addr_space();

			std::vector<std::uint8_t> a(length), b(length);
			space.read_mem(source1, a.data(), length);
			space.read_mem(source2, b.data(), length);

			const auto matched = static_cast<std::uint64_t>(
				std::mismatch(a.begin(), a.end(), b.begin()).first - a.begin());

			THREAD_LOG_INFO("RtlCompareMemory(0x{:X}, 0x{:X}, {}) -> {}",
				source1, source2, length, matched);

			return matched;
		});

	
	state.redirect(mod, "RtlMultiByteToUnicodeN",
		[](vcpu& cpu, const addr_t unicode_string, const std::uint32_t max_bytes_in_unicode_string,
			emu_object<std::uint32_t> bytes_in_unicode_string, const addr_t multi_byte_string,
			const std::uint32_t bytes_in_multi_byte_string) -> NTSTATUS
		{
			auto& space = *cpu.curr_addr_space();

			std::string narrow(bytes_in_multi_byte_string, '\0');

			if (bytes_in_multi_byte_string)
				space.read_mem(multi_byte_string, narrow.data(), bytes_in_multi_byte_string);

			const auto chars = std::min<std::size_t>(narrow.size(),
				max_bytes_in_unicode_string / sizeof(char16_t));
			const auto wide = widen_string(std::string_view(narrow).substr(0, chars));

			if (bytes_in_unicode_string)
				bytes_in_unicode_string.write(static_cast<std::uint32_t>(wide.size() * sizeof(char16_t)));

			if (unicode_string && !wide.empty())
				space.write_mem(unicode_string, wide.data(), wide.size() * sizeof(char16_t));

			THREAD_LOG_INFO("RtlMultiByteToUnicodeN(in={} bytes, out={} bytes) -> '{}'",
				bytes_in_multi_byte_string, wide.size() * sizeof(char16_t), narrow_wstring(wide));

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlUnicodeToUTF8N",
		[](vcpu& cpu, const addr_t utf8_string_destination, const std::uint32_t utf8_string_max_byte_count,
			emu_object<std::uint32_t> utf8_string_actual_byte_count, const addr_t unicode_string_source,
			const std::uint32_t unicode_string_byte_count) -> NTSTATUS
		{
			auto& space = *cpu.curr_addr_space();

			std::u16string wide(unicode_string_byte_count / sizeof(char16_t), u'\0');

			if (unicode_string_byte_count)
				space.read_mem(unicode_string_source, wide.data(), unicode_string_byte_count);

			const auto narrow = narrow_wstring(wide);
			const auto written = std::min<std::size_t>(narrow.size(), utf8_string_max_byte_count);

			if (utf8_string_actual_byte_count)
				utf8_string_actual_byte_count.write(static_cast<std::uint32_t>(written));

			if (utf8_string_destination && written)
				space.write_mem(utf8_string_destination, narrow.data(), written);

			THREAD_LOG_INFO("RtlUnicodeToUTF8N(in={} bytes, out={} bytes) -> '{}'",
				unicode_string_byte_count, written, narrow.substr(0, written));

			return written < narrow.size() ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
		});

	
	state.redirect(mod, "RtlGetDefaultCodePage",
		[](vcpu&, emu_object<std::uint16_t> ansi_code_page,
			emu_object<std::uint16_t> oem_code_page)
		{
			constexpr std::uint16_t ansi_latin1 = 1252;
			constexpr std::uint16_t oem_us = 437;

			if (ansi_code_page)
				ansi_code_page.write(ansi_latin1);

			if (oem_code_page)
				oem_code_page.write(oem_us);

			THREAD_LOG_INFO("RtlGetDefaultCodePage() -> ansi={}, oem={}", ansi_latin1, oem_us);
		});

	state.redirect(mod, "RtlAnsiStringToUnicodeString",
		[st](vcpu& cpu, emu_object<_UNICODE_STRING> destination_string,
			emu_object<_STRING> source_string, const std::uint8_t allocate_destination_string)
			-> NTSTATUS
		{
			if (!destination_string || !source_string)
				return STATUS_INVALID_PARAMETER;

			const auto narrow = win::read_ansi_string(source_string);
			const auto wide = widen_string(narrow);

			const auto length = wide.size() * sizeof(char16_t);
			const auto needed = length + sizeof(char16_t);

			if (needed > max_counted_string_bytes)
			{
				THREAD_LOG_WARN("RtlAnsiStringToUnicodeString: '{}' needs {} bytes, which a "
					"counted string cannot describe", narrow, needed);
				return STATUS_INVALID_PARAMETER_2;
			}

			auto out = destination_string.read();

			if (allocate_destination_string)
			{
				const auto buffer = st->pool.allocate(needed, string_pool_tag, true);

				if (!buffer)
				{
					THREAD_LOG_ERR("RtlAnsiStringToUnicodeString: out of pool for {} bytes",
						needed);
					return STATUS_NO_MEMORY;
				}

				out.Buffer = guest_ptr<char16_t>(buffer);
				out.MaximumLength = static_cast<unsigned short>(needed);
			}
			else if (needed > out.MaximumLength)
			{
				THREAD_LOG_WARN("RtlAnsiStringToUnicodeString: '{}' needs {} bytes, destination "
					"holds {}", narrow, needed, out.MaximumLength);
				return STATUS_BUFFER_OVERFLOW;
			}

			out.Length = static_cast<unsigned short>(length);
			destination_string.write(out);

			guest::write_wstring_buffer(*cpu.curr_addr_space(), guest_va(out.Buffer),
				out.MaximumLength / sizeof(char16_t), wide);

			THREAD_LOG_INFO("RtlAnsiStringToUnicodeString('{}', allocate={}) -> 0x{:X}, {} bytes",
				narrow, allocate_destination_string, guest_va(out.Buffer), out.Length);

			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "RtlFreeUnicodeString",
		[st](vcpu&, emu_object<_UNICODE_STRING> unicode_string)
		{
			if (!unicode_string)
				return;

			const auto str = unicode_string.read();
			const auto buffer = guest_va(str.Buffer);

			if (!buffer)
				return;

			unicode_string.write(_UNICODE_STRING{});

			if (!st->pool.free(buffer))
			{
				
				THREAD_LOG_ERR("RtlFreeUnicodeString: 0x{:X} is not a live pool allocation",
					buffer);
				return;
			}

			THREAD_LOG_INFO("RtlFreeUnicodeString(0x{:X}): freed 0x{:X}",
				unicode_string.address(), buffer);
		});

	state.redirect(mod, "RtlDuplicateUnicodeString",
		[st](vcpu& cpu, const std::uint32_t flags, emu_object<_UNICODE_STRING> string_in,
			emu_object<_UNICODE_STRING> string_out) -> NTSTATUS
		{
			constexpr std::uint32_t duplicate_null_terminate = 0x1;
			constexpr std::uint32_t duplicate_allocate_null_string = 0x2;
			constexpr std::uint32_t duplicate_known_flags =
				duplicate_null_terminate | duplicate_allocate_null_string;

			if (!string_in || !string_out || (flags & ~duplicate_known_flags))
				return STATUS_INVALID_PARAMETER;

			const auto source = win::read_unicode_string(string_in);

			if (source.empty() && !(flags & duplicate_allocate_null_string))
			{
				string_out.write(_UNICODE_STRING{});

				THREAD_LOG_INFO("RtlDuplicateUnicodeString(flags=0x{:X}, ''): empty", flags);

				return STATUS_SUCCESS;
			}

			const auto length = source.size() * sizeof(char16_t);
			const auto needed = (flags & duplicate_null_terminate)
				? length + sizeof(char16_t)
				: std::max<std::size_t>(length, sizeof(char16_t));

			const auto buffer = st->pool.allocate(needed, string_pool_tag, true);

			if (!buffer)
			{
				THREAD_LOG_ERR("RtlDuplicateUnicodeString: out of pool for {} bytes", needed);
				return STATUS_NO_MEMORY;
			}

			if (!source.empty())
				cpu.curr_addr_space()->write_mem(buffer, source.data(), length);

			string_out.write(_UNICODE_STRING{
				.Length = static_cast<unsigned short>(length),
				.MaximumLength = static_cast<unsigned short>(needed),
				.Buffer = guest_ptr<char16_t>(buffer),
			});

			THREAD_LOG_INFO("RtlDuplicateUnicodeString(flags=0x{:X}, '{}') -> 0x{:X}, {} bytes",
				flags, narrow_wstring(source), buffer, needed);

			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "RtlCopyUnicodeString",
		[](vcpu& cpu, emu_object<_UNICODE_STRING> destination, emu_object<_UNICODE_STRING> source)
		{
			if (!destination)
				return;

			auto& space = *cpu.curr_addr_space();
			const auto src = source ? source.read() : _UNICODE_STRING{};
			auto dst = destination.read();

			const auto copy_bytes = std::min<std::size_t>(src.Length, dst.MaximumLength);
			const auto src_va = guest_va(src.Buffer);
			const auto dst_va = guest_va(dst.Buffer);

			if (copy_bytes && src_va && dst_va)
			{
				std::vector<std::uint8_t> bytes(copy_bytes);
				space.read_mem(src_va, bytes.data(), copy_bytes);
				space.write_mem(dst_va, bytes.data(), copy_bytes);
			}
			else if (!dst.MaximumLength && dst_va)
			{
				
			}

			dst.Length = static_cast<unsigned short>(copy_bytes);
			destination.write(dst);

			THREAD_LOG_INFO("RtlCopyUnicodeString(dst=0x{:X}, src=0x{:X}): {} bytes",
				destination.address(), source.address(), copy_bytes);
		});

	
	
	
	state.redirect(mod, "RtlAnsiCharToUnicodeChar",
		[st](vcpu& cpu, emu_object<addr_t> source) -> addr_t
		{
			if (!source)
				return 0;

			auto& space = *cpu.curr_addr_space();
			const auto at = source.read();

			if (!at)
				return 0;

			const auto ch = space.read_mem<std::uint8_t>(at);
			source.write(at + 1);

			THREAD_LOG_INFO("RtlAnsiCharToUnicodeChar(0x{:X}) -> 0x{:X}: '{}'",
				at, static_cast<std::uint32_t>(ch),
				narrow_wstring(std::u16string(1, static_cast<char16_t>(ch))));

			return static_cast<addr_t>(ch);
		});

	state.redirect(mod, "RtlInitUnicodeStringEx",
		[](vcpu& cpu, emu_object<_UNICODE_STRING> destination, const addr_t source) -> NTSTATUS
		{
			if (!destination)
				return STATUS_INVALID_PARAMETER;

			_UNICODE_STRING out{};

			if (source)
			{
				const auto s = guest::read_wstring(*cpu.curr_addr_space(), source);
				const auto length = s.size() * sizeof(char16_t);

				if (length > max_counted_string_bytes - sizeof(char16_t))
				{
					THREAD_LOG_WARN("RtlInitUnicodeStringEx: {} bytes do not fit a counted string",
						length);
					return 0xC0000106; 
				}

				out.Buffer = guest_ptr<char16_t>(source);
				out.Length = static_cast<unsigned short>(length);
				out.MaximumLength = static_cast<unsigned short>(length + sizeof(char16_t));
			}

			destination.write(out);

			THREAD_LOG_INFO("RtlInitUnicodeStringEx(dest=0x{:X}, src=0x{:X}): len={}",
				destination.address(), source, out.Length);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlAppendUnicodeStringToString",
		[](vcpu& cpu, emu_object<_UNICODE_STRING> destination,
			emu_object<_UNICODE_STRING> source) -> NTSTATUS
		{
			if (!destination)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			auto dst = destination.read();
			const auto src = source ? source.read() : _UNICODE_STRING{};
			const auto bytes = static_cast<std::size_t>(src.Length);

			if (static_cast<std::size_t>(dst.Length) + bytes > dst.MaximumLength)
				return STATUS_BUFFER_TOO_SMALL;

			const auto src_va = guest_va(src.Buffer);
			const auto dst_va = guest_va(dst.Buffer);

			if (bytes && src_va && dst_va)
			{
				std::vector<std::uint8_t> buf(bytes);
				space.read_mem(src_va, buf.data(), bytes);
				space.write_mem(dst_va + dst.Length, buf.data(), bytes);
			}

			dst.Length = static_cast<unsigned short>(dst.Length + bytes);
			destination.write(dst);

			THREAD_LOG_INFO("RtlAppendUnicodeStringToString(dst=0x{:X}, src=0x{:X}): +{} bytes -> {}",
				destination.address(), source.address(), bytes, dst.Length);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlAppendUnicodeToString",
		[](vcpu& cpu, emu_object<_UNICODE_STRING> destination,
			const addr_t source) -> NTSTATUS
		{
			if (!destination)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			const auto s = source ? guest::read_wstring(space, source) : std::u16string{};
			const auto bytes = s.size() * sizeof(char16_t);
			auto dst = destination.read();

			if (static_cast<std::size_t>(dst.Length) + bytes + sizeof(char16_t) > dst.MaximumLength)
				return STATUS_BUFFER_TOO_SMALL;

			const auto dst_va = guest_va(dst.Buffer);

			if (dst_va)
			{
				if (bytes)
					space.write_mem(dst_va + dst.Length, s.data(), bytes);

				space.write_mem<char16_t>(dst_va + dst.Length + bytes, 0);
			}

			dst.Length = static_cast<unsigned short>(dst.Length + bytes);
			destination.write(dst);

			THREAD_LOG_INFO("RtlAppendUnicodeToString(dst=0x{:X}, '{}'): +{} bytes -> {}",
				destination.address(), narrow_wstring(s), bytes, dst.Length);

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlIntegerToUnicodeString",
		[](vcpu& cpu, const std::uint32_t value, const std::uint32_t base,
			emu_object<_UNICODE_STRING> string) -> NTSTATUS
		{
			if (!string)
				return STATUS_INVALID_PARAMETER;

			if (base != 0 && base != 2 && base != 8 && base != 10 && base != 16)
				return STATUS_INVALID_PARAMETER;

			const auto radix = base ? base : 10;
			constexpr char16_t digits[] = u"0123456789ABCDEF";

			std::u16string reversed;
			auto v = value;

			if (!v)
				reversed.push_back(u'0');

			while (v)
			{
				reversed.push_back(digits[v % radix]);
				v /= radix;
			}

			const auto needed = reversed.size() * sizeof(char16_t);
			auto out = string.read();

			if (needed > out.MaximumLength)
				return STATUS_BUFFER_OVERFLOW;

			const auto buffer = guest_va(out.Buffer);

			if (buffer)
			{
				for (std::size_t i = 0; i < reversed.size(); ++i)
					cpu.curr_addr_space()->write_mem<char16_t>(buffer + i * sizeof(char16_t),
						reversed[reversed.size() - 1 - i]);
			}

			out.Length = static_cast<unsigned short>(needed);
			string.write(out);

			THREAD_LOG_INFO("RtlIntegerToUnicodeString({}, base={}) -> '{}'", value, base,
				narrow_wstring(std::u16string(reversed.rbegin(), reversed.rend())));

			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlUnicodeStringToInteger",
		[](vcpu&, emu_object<_UNICODE_STRING> string, const std::uint32_t base,
			emu_object<std::uint32_t> value) -> NTSTATUS
		{
			if (!string || !value)
				return STATUS_INVALID_PARAMETER;

			if (base != 0 && base != 2 && base != 8 && base != 10 && base != 16)
				return STATUS_INVALID_PARAMETER;

			const auto radix = base ? base : 10;
			const auto text = win::read_unicode_string(string);
			std::uint64_t result = 0;
			bool any = false;

			for (const auto c : text)
			{
				unsigned digit = 0;

				if (c >= u'0' && c <= u'9') digit = c - u'0';
				else if (c >= u'a' && c <= u'z') digit = c - u'a' + 10;
				else if (c >= u'A' && c <= u'Z') digit = c - u'A' + 10;
				else if (c == u' ' || c == u'\t') { if (any) break; else continue; }
				else break;

				if (digit >= radix)
					break;

				result = result * radix + digit;
				any = true;
			}

			value.write(static_cast<std::uint32_t>(result));

			THREAD_LOG_INFO("RtlUnicodeStringToInteger('{}', base={}) -> {}",
				narrow_wstring(text), base, static_cast<std::uint32_t>(result));

			return any ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
		});

	
	state.redirect(mod, "RtlSubAuthoritySid",
		[](vcpu&, const addr_t sid, const std::uint32_t sub_authority) -> addr_t
		{
			const auto addr = sid ? sid + 8 + sub_authority * sizeof(std::uint32_t) : 0;

			THREAD_LOG_INFO("RtlSubAuthoritySid(0x{:X}, {}) -> 0x{:X}", sid, sub_authority, addr);
			return addr;
		});

	state.redirect(mod, "RtlUnicodeStringToAnsiString",
		[st](vcpu& cpu, emu_object<_STRING> destination_string,
			emu_object<_UNICODE_STRING> source_string, const std::uint8_t allocate_destination_string)
			-> NTSTATUS
		{
			if (!destination_string || !source_string)
				return STATUS_INVALID_PARAMETER;

			const auto narrow = narrow_wstring(win::read_unicode_string(source_string));
			const auto length = narrow.size();
			const auto needed = length + 1;

			if (needed > max_counted_string_bytes)
			{
				THREAD_LOG_WARN("RtlUnicodeStringToAnsiString: '{}' needs {} bytes, which a "
					"counted string cannot describe", narrow, needed);
				return STATUS_INVALID_PARAMETER_2;
			}

			auto out = destination_string.read();

			if (allocate_destination_string)
			{
				const auto buffer = st->pool.allocate(needed, string_pool_tag, true);

				if (!buffer)
				{
					THREAD_LOG_ERR("RtlUnicodeStringToAnsiString: out of pool for {} bytes",
						needed);
					return STATUS_NO_MEMORY;
				}

				out.Buffer = guest_ptr<char>(buffer);
				out.MaximumLength = static_cast<unsigned short>(needed);
			}
			else if (needed > out.MaximumLength)
			{
				THREAD_LOG_WARN("RtlUnicodeStringToAnsiString: '{}' needs {} bytes, destination "
					"holds {}", narrow, needed, out.MaximumLength);
				return STATUS_BUFFER_OVERFLOW;
			}

			out.Length = static_cast<unsigned short>(length);
			destination_string.write(out);

			auto& space = *cpu.curr_addr_space();
			const auto buffer = guest_va(out.Buffer);

			if (buffer)
			{
				if (length)
					space.write_mem(buffer, narrow.data(), length);

				space.write_mem<char>(buffer + length, 0);
			}

			THREAD_LOG_INFO("RtlUnicodeStringToAnsiString('{}', allocate={}) -> 0x{:X}, {} bytes",
				narrow, allocate_destination_string, buffer, out.Length);

			return STATUS_SUCCESS;
		});

	
	state.redirect(mod, "RtlCreateUnicodeString",
		[st](vcpu& cpu, emu_object<_UNICODE_STRING> destination, const addr_t source) -> bool
		{
			if (!destination || !source)
				return false;

			const auto text = guest::read_wstring(*cpu.curr_addr_space(), source);
			const auto length = text.size() * sizeof(char16_t);
			const auto needed = length + sizeof(char16_t);

			if (needed > max_counted_string_bytes)
			{
				THREAD_LOG_WARN("RtlCreateUnicodeString: '{}' needs {} bytes, which a counted "
					"string cannot describe", narrow_wstring(text), needed);
				return false;
			}

			const auto buffer = st->pool.allocate(needed, string_pool_tag, true);

			if (!buffer)
			{
				THREAD_LOG_ERR("RtlCreateUnicodeString: out of pool for {} bytes", needed);
				return false;
			}

			auto& space = *cpu.curr_addr_space();

			if (length)
				space.write_mem(buffer, text.data(), length);

			space.write_mem<char16_t>(buffer + length, u'\0');

			destination.write(_UNICODE_STRING{
				.Length = static_cast<unsigned short>(length),
				.MaximumLength = static_cast<unsigned short>(needed),
				.Buffer = guest_ptr<char16_t>(buffer),
			});

			THREAD_LOG_INFO("RtlCreateUnicodeString('{}', dest=0x{:X}) -> true (0x{:X})",
				narrow_wstring(text), destination.address(), buffer);
			return true;
		});

	state.redirect(mod, "RtlHashUnicodeString",
		[](vcpu&, emu_object<_UNICODE_STRING> string, const std::uint8_t case_insensitive,
			const std::uint16_t algorithm, emu_object<std::uint32_t> hash_value) -> NTSTATUS
		{
			if (!string || !hash_value)
				return STATUS_INVALID_PARAMETER;

			if (algorithm != 0 && algorithm != 1)
				return STATUS_INVALID_PARAMETER;

			const auto text = win::read_unicode_string(string);
			std::uint32_t hash = 0;

			for (auto c : text)
			{
				if (case_insensitive && c >= u'a' && c <= u'z')
					c = static_cast<char16_t>(c - 32);

				hash = hash * 65599u + static_cast<std::uint16_t>(c);
			}

			hash_value.write(hash);

			THREAD_LOG_INFO("RtlHashUnicodeString('{}', ci={}, alg={}) -> 0x{:X}",
				narrow_wstring(text), case_insensitive, algorithm, hash);
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlDowncaseUnicodeString",
		[st](vcpu& cpu, emu_object<_UNICODE_STRING> destination,
			emu_object<_UNICODE_STRING> source, const std::uint8_t allocate) -> NTSTATUS
		{
			if (!destination || !source)
				return STATUS_INVALID_PARAMETER;

			const auto original = win::read_unicode_string(source);
			std::u16string text = original;

			for (auto& c : text)
			{
				if (c >= u'A' && c <= u'Z')
					c = static_cast<char16_t>(c + 32);
			}

			const auto length = text.size() * sizeof(char16_t);
			const auto needed = length + sizeof(char16_t);

			if (needed > max_counted_string_bytes)
				return STATUS_INVALID_PARAMETER_2;

			auto out = destination.read();

			if (allocate)
			{
				const auto buffer = st->pool.allocate(needed, string_pool_tag, true);

				if (!buffer)
					return STATUS_NO_MEMORY;

				out.Buffer = guest_ptr<char16_t>(buffer);
				out.MaximumLength = static_cast<unsigned short>(needed);
			}
			else if (needed > out.MaximumLength)
			{
				return STATUS_BUFFER_OVERFLOW;
			}

			out.Length = static_cast<unsigned short>(length);
			destination.write(out);

			auto& space = *cpu.curr_addr_space();
			const auto buffer = guest_va(out.Buffer);

			if (buffer)
			{
				if (length)
					space.write_mem(buffer, text.data(), length);

				space.write_mem<char16_t>(buffer + length, u'\0');
			}

			THREAD_LOG_INFO("RtlDowncaseUnicodeString('{}', allocate={}) -> '{}'",
				narrow_wstring(original), allocate, narrow_wstring(text));
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlInt64ToUnicodeString",
		[](vcpu& cpu, const std::uint64_t value, const std::uint32_t base,
			emu_object<_UNICODE_STRING> string) -> NTSTATUS
		{
			if (!string)
				return STATUS_INVALID_PARAMETER;

			const auto radix = base ? base : 10;

			if (radix != 2 && radix != 8 && radix != 10 && radix != 16)
				return STATUS_INVALID_PARAMETER;

			constexpr char digits[] = "0123456789ABCDEF";
			std::u16string text;
			auto v = value;

			do
			{
				text.insert(text.begin(), static_cast<char16_t>(digits[v % radix]));
				v /= radix;
			} while (v);

			const auto length = text.size() * sizeof(char16_t);
			auto out = string.read();
			out.Length = static_cast<unsigned short>(length);
			string.write(out);

			if (length > out.MaximumLength)
			{
				THREAD_LOG_WARN("RtlInt64ToUnicodeString(0x{:X}, base={}): needs {} bytes, "
					"buffer holds {}", value, radix, length, out.MaximumLength);
				return STATUS_BUFFER_OVERFLOW;
			}

			auto& space = *cpu.curr_addr_space();
			const auto buffer = guest_va(out.Buffer);

			if (buffer)
			{
				if (length)
					space.write_mem(buffer, text.data(), length);

				if (out.MaximumLength > length)
					space.write_mem<char16_t>(buffer + length, u'\0');
			}

			THREAD_LOG_INFO("RtlInt64ToUnicodeString(0x{:X}, base={}) -> '{}'",
				value, radix, narrow_wstring(text));
			return STATUS_SUCCESS;
		});

	state.redirect(mod, "RtlGetNtSystemRoot",
		[st](vcpu& cpu) -> addr_t
		{
			const std::u16string root = u"C:\\Windows";
			const auto bytes = (root.size() + 1) * sizeof(char16_t);
			const auto buffer = st->pool.allocate(bytes, string_pool_tag, true);

			if (!buffer)
				return 0;

			auto& space = *cpu.curr_addr_space();
			space.write_mem(buffer, root.data(), root.size() * sizeof(char16_t));
			space.write_mem<char16_t>(buffer + root.size() * sizeof(char16_t), u'\0');

			THREAD_LOG_INFO("RtlGetNtSystemRoot() -> 0x{:X} ('{}')",
				buffer, narrow_wstring(root));
			return buffer;
		});

	state.redirect(mod, "RtlEqualString",
		[](vcpu& cpu, emu_object<_STRING> string1, emu_object<_STRING> string2,
			const std::uint8_t case_insensitive) -> bool
		{
			auto& space = *cpu.curr_addr_space();
			const auto read_ansi = [&space](emu_object<_STRING> string) -> std::string
			{
				if (!string)
					return {};

				const auto s = string.read();
				std::string out;

				if (s.Length && guest_va(s.Buffer))
				{
					out.resize(s.Length);
					space.read_mem(guest_va(s.Buffer), out.data(), s.Length);
				}

				return out;
			};

			auto a = read_ansi(string1);
			auto b = read_ansi(string2);
			bool result = a.size() == b.size();

			for (std::size_t i = 0; result && i < a.size(); ++i)
			{
				auto x = static_cast<unsigned char>(a[i]);
				auto y = static_cast<unsigned char>(b[i]);

				if (case_insensitive)
				{
					if (x >= 'a' && x <= 'z') x = static_cast<unsigned char>(x - 32);
					if (y >= 'a' && y <= 'z') y = static_cast<unsigned char>(y - 32);
				}

				result = x == y;
			}

			THREAD_LOG_INFO("RtlEqualString('{}', '{}', ci={}) -> {}",
				a, b, case_insensitive, result);
			return result;
		});

	state.redirect(mod, "RtlOemStringToUnicodeString",
		[st](vcpu& cpu, emu_object<_UNICODE_STRING> destination, emu_object<_STRING> source,
			const std::uint8_t allocate_destination) -> NTSTATUS
		{
			if (!destination || !source)
				return STATUS_INVALID_PARAMETER;

			auto& space = *cpu.curr_addr_space();
			const auto src = source.read();
			std::string narrow;

			if (src.Length && guest_va(src.Buffer))
			{
				narrow.resize(src.Length);
				space.read_mem(guest_va(src.Buffer), narrow.data(), src.Length);
			}

			const auto wide = widen_string(narrow);
			const auto length = wide.size() * sizeof(char16_t);
			const auto needed = length + sizeof(char16_t);

			if (needed > max_counted_string_bytes)
				return STATUS_INVALID_PARAMETER_2;

			auto out = destination.read();

			if (allocate_destination)
			{
				const auto buffer = st->pool.allocate(needed, string_pool_tag, true);

				if (!buffer)
					return STATUS_NO_MEMORY;

				out.Buffer = guest_ptr<char16_t>(buffer);
				out.MaximumLength = static_cast<unsigned short>(needed);
			}
			else if (needed > out.MaximumLength)
			{
				return STATUS_BUFFER_OVERFLOW;
			}

			out.Length = static_cast<unsigned short>(length);
			destination.write(out);

			const auto buffer = guest_va(out.Buffer);

			if (buffer)
			{
				if (length)
					space.write_mem(buffer, wide.data(), length);

				space.write_mem<char16_t>(buffer + length, u'\0');
			}

			THREAD_LOG_INFO("RtlOemStringToUnicodeString('{}', allocate={}) -> 0x{:X}, {} bytes",
				narrow, allocate_destination, buffer, out.Length);

			return STATUS_SUCCESS;
		});

	const auto wide_cmp = [](const std::u16string& a, const std::u16string& b,
		const std::size_t limit, const bool case_insensitive) -> std::int32_t
	{
		std::size_t n = 0;

		for (;;)
		{
			if (n == limit)
				return 0;

			const auto ca = n < a.size() ? a[n] : char16_t{};
			const auto cb = n < b.size() ? b[n] : char16_t{};
			auto xa = ca;
			auto xb = cb;

			if (case_insensitive)
			{
				if (xa >= u'A' && xa <= u'Z') xa = static_cast<char16_t>(xa + 32);
				if (xb >= u'A' && xb <= u'Z') xb = static_cast<char16_t>(xb + 32);
			}

			if (xa != xb)
				return xa < xb ? -1 : 1;

			if (ca == 0 || cb == 0)
				return 0;

			++n;
		}
	};

	const auto add_wide_cmp = [&state, &mod, wide_cmp](const char* name, const bool bounded,
		const bool case_insensitive)
	{
		state.redirect(mod, name,
			[name, wide_cmp, bounded, case_insensitive](vcpu& cpu, const addr_t a, const addr_t b,
				const std::uint64_t limit) -> std::int32_t
			{
				auto& space = *cpu.curr_addr_space();
				const auto sa = a ? guest::read_wstring(space, a) : std::u16string{};
				const auto sb = b ? guest::read_wstring(space, b) : std::u16string{};
				const auto r = wide_cmp(sa, sb,
					bounded ? static_cast<std::size_t>(limit) : std::size_t(-1), case_insensitive);

				THREAD_LOG_INFO("{}(0x{:X}, 0x{:X}) -> {}", name, a, b, r);
				return r;
			});
	};

	add_wide_cmp("wcscmp", false, false);
	add_wide_cmp("_wcsicmp", false, true);
	add_wide_cmp("wcsncmp", true, false);
	add_wide_cmp("_wcsnicmp", true, true);
}
