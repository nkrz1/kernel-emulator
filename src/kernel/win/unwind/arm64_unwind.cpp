#include "../../../target.hpp"
#if defined(KERNEMUL_ARCH_ARM64)
#include "arm64_unwind.hpp"
#include "../exception.hpp"
#include "../types.hpp"
#include "../../process.hpp"
#include "../../../emu/emu.hpp"
#include "../../../emu/arm64/arch.hpp"
#include "../../../util/log.hpp"

namespace win {

namespace {

constexpr int reg_fp = 29;
constexpr int reg_lr = 30;

struct xdata_header
{
	std::uint32_t function_length;  
	std::uint32_t epilog_count;
	std::uint32_t code_words;
	bool exception_data;
	bool epilog_in_header;
	const std::uint32_t* epilog_scopes;   
	const std::uint8_t* codes;
	const std::uint32_t* after_codes;
};


constexpr std::size_t code_len(const std::uint8_t b0)
{
	if ((b0 & 0x80) == 0x00) return 1;   
	if ((b0 & 0xC0) == 0x80) return 1;   
	if (b0 == 0xE0)          return 4;   
	if (b0 == 0xE2)          return 2;   
	if (b0 >= 0xE1)          return 1;   
	return 2;                            
}


std::optional<xdata_header> parse_xdata(const std::uint8_t* img_base, const std::uint32_t rva)
{
	const auto* words = reinterpret_cast<const std::uint32_t*>(img_base + rva);
	const std::uint32_t w0 = words[0];

	xdata_header h{};
	h.function_length  = (w0 & 0x3FFFF) * 4;
	h.exception_data   = (w0 >> 20) & 1;
	h.epilog_in_header = (w0 >> 21) & 1;
	h.epilog_count     = (w0 >> 22) & 0x1F;
	h.code_words       = (w0 >> 27) & 0x1F;

	const std::uint32_t version = (w0 >> 18) & 3;
	if (version != 0)
	{
		LOG_WARN("unsupported arm64 xdata version {}", version);
		return std::nullopt;
	}

	std::size_t next = 1;

	
	if (h.epilog_count == 0 && h.code_words == 0)
	{
		const std::uint32_t w1 = words[next++];
		h.epilog_count = w1 & 0xFFFF;
		h.code_words   = (w1 >> 16) & 0xFF;
	}

	
	h.epilog_scopes = h.epilog_in_header ? nullptr : (words + next);
	if (!h.epilog_in_header)
		next += h.epilog_count;

	h.codes = reinterpret_cast<const std::uint8_t*>(words + next);
	h.after_codes = words + next + h.code_words;
	return h;
}


class code_replayer
{
public:
	code_replayer(addr_space& mem, unwind_context& ctx)
		: mem_(mem), ctx_(ctx) {}

	
	bool run(const std::uint8_t* codes, const std::size_t size)
	{
		for (std::size_t i = 0; i < size; )
		{
			const std::uint8_t b0 = codes[i];
			const auto b1 = [&]() -> std::uint8_t { return i + 1 < size ? codes[i + 1] : 0; };

			if ((b0 & 0xE0) == 0x00)            
			{
				ctx_.sp += (b0 & 0x1F) * 16ull;
				i += 1;
			}
			else if ((b0 & 0xE0) == 0x20)       
			{
				load_pair(19, 0);
				ctx_.sp += (b0 & 0x1F) * 8ull;
				i += 1;
			}
			else if ((b0 & 0xC0) == 0x40)       
			{
				load_pair(reg_fp, (b0 & 0x3F) * 8ull);
				i += 1;
			}
			else if ((b0 & 0xC0) == 0x80)       
			{
				load_pair(reg_fp, 0);
				ctx_.sp += ((b0 & 0x3F) + 1) * 8ull;
				i += 1;
			}
			else if ((b0 & 0xF8) == 0xC0)       
			{
				ctx_.sp += ((((b0 & 0x07) << 8) | b1()) * 16ull);
				i += 2;
			}
			else if ((b0 & 0xFC) == 0xC8)       
			{
				const int x = ((b0 & 0x03) << 2) | (b1() >> 6);
				mark_pair(19 + x, (b1() & 0x3F) * 8ull, false);
				load_pair(19 + x, (b1() & 0x3F) * 8ull);
				i += 2;
			}
			else if ((b0 & 0xFC) == 0xCC)       
			{
				const int x = ((b0 & 0x03) << 2) | (b1() >> 6);
				mark_pair(19 + x, 0, false);
				load_pair(19 + x, 0);
				ctx_.sp += ((b1() & 0x3F) + 1) * 8ull;
				i += 2;
			}
			else if ((b0 & 0xFC) == 0xD0)       
			{
				const int x = ((b0 & 0x03) << 2) | (b1() >> 6);
				load_reg(19 + x, (b1() & 0x3F) * 8ull);
				i += 2;
			}
			else if ((b0 & 0xFE) == 0xD4)       
			{
				const int x = ((b0 & 0x01) << 3) | (b1() >> 5);
				load_reg(19 + x, 0);
				ctx_.sp += ((b1() & 0x1F) + 1) * 8ull;
				i += 2;
			}
			else if ((b0 & 0xFE) == 0xD6)       
			{
				const int x = ((b0 & 0x01) << 2) | (b1() >> 6);
				const auto off = (b1() & 0x3F) * 8ull;
				load_reg(19 + 2 * x, off);
				load_reg(reg_lr, off + 8);
				i += 2;
			}
			else if ((b0 & 0xFE) == 0xD8)       
			{
				const int x = ((b0 & 0x01) << 2) | (b1() >> 6);
				const auto off = (b1() & 0x3F) * 8ull;
				mark_pair(x, off, true);
				load_fp_pair(x, off);
				i += 2;
			}
			else if ((b0 & 0xFE) == 0xDA)       
			{
				const int x = ((b0 & 0x01) << 2) | (b1() >> 6);
				mark_pair(x, 0, true);
				load_fp_pair(x, 0);
				ctx_.sp += ((b1() & 0x3F) + 1) * 8ull;
				i += 2;
			}
			else if ((b0 & 0xFE) == 0xDC)       
			{
				const int x = ((b0 & 0x01) << 2) | (b1() >> 6);
				load_fp(x, (b1() & 0x3F) * 8ull);
				i += 2;
			}
			else if (b0 == 0xDE)                
			{
				load_fp(b1() >> 5, 0);
				ctx_.sp += ((b1() & 0x1F) + 1) * 8ull;
				i += 2;
			}
			else if (b0 == 0xE0)                
			{
				const std::uint64_t x =
					(static_cast<std::uint64_t>(codes[i + 1]) << 16) |
					(static_cast<std::uint64_t>(codes[i + 2]) << 8) |
					 static_cast<std::uint64_t>(codes[i + 3]);
				ctx_.sp += x * 16ull;
				i += 4;
			}
			else if (b0 == 0xE1)                
			{
				ctx_.sp = ctx_.gp[reg_fp];
				i += 1;
			}
			else if (b0 == 0xE2)                
			{
				ctx_.sp = ctx_.gp[reg_fp] - b1() * 8ull;
				i += 2;
			}
			else if (b0 == 0xE3)                
			{
				i += 1;
			}
			else if (b0 == 0xE4 || b0 == 0xE5)  
			{
				return true;
			}
			else if (b0 == 0xE6)                
			{
				
				last_pair_reg_ += 2;
				last_pair_off_ += 16;

				if (last_pair_fp_)
					load_fp_pair(last_pair_reg_, last_pair_off_);
				else
					load_pair(last_pair_reg_, last_pair_off_);

				i += 1;
			}
			else if (b0 == 0xFC)                
			{
				
				i += 1;
			}
			else
			{
				LOG_WARN("unhandled arm64 unwind opcode 0x{:02X}", b0);
				return false;
			}
		}

		return true;
	}

private:
	void load_reg(const int reg, const std::uint64_t off)
	{
		if (reg < unwind_context::max_gp)
			ctx_.gp[reg] = mem_.read_mem<addr_t>(ctx_.sp + off);
	}

	void load_pair(const int reg, const std::uint64_t off)
	{
		load_reg(reg, off);
		load_reg(reg == reg_fp ? reg_lr : reg + 1, off + 8);
	}

	
	void load_fp(const int n, const std::uint64_t off)
	{
		if (n < unwind_context::max_fp)
			ctx_.fp_regs[n] = mem_.read_mem<addr_t>(ctx_.sp + off);
	}

	void load_fp_pair(const int n, const std::uint64_t off)
	{
		load_fp(n, off);
		load_fp(n + 1, off + 8);
	}

	void mark_pair(const int reg, const std::uint64_t off, const bool is_fp)
	{
		last_pair_reg_ = reg;
		last_pair_off_ = off;
		last_pair_fp_ = is_fp;
	}

	addr_space& mem_;
	unwind_context& ctx_;

	int last_pair_reg_ = 19;
	std::uint64_t last_pair_off_ = 0;
	bool last_pair_fp_ = false;
};

std::optional<std::pair<std::size_t, std::uint32_t>> find_epilog(
	const xdata_header& hdr, const std::uint32_t rva, const std::size_t total)
{
	auto extent = [&](std::size_t at) -> std::uint32_t
	{
		std::uint32_t insns = 0;
		while (at < total)
		{
			const std::uint8_t b0 = hdr.codes[at];
			++insns;
			if (b0 == 0xE4 || b0 == 0xE5)
				break;
			at += code_len(b0);
		}
		return insns;
	};

	if (hdr.epilog_in_header)
	{
		const std::size_t at = hdr.epilog_count;
		if (at >= total)
			return std::nullopt;

		const auto insns = extent(at);
		const std::uint32_t begin = hdr.function_length - insns * 4;
		if (rva >= begin && rva < hdr.function_length)
			return std::make_pair(at, (rva - begin) / 4);

		return std::nullopt;
	}

	for (std::uint32_t i = 0; i < hdr.epilog_count; ++i)
	{
		const std::uint32_t word = hdr.epilog_scopes[i];
		const std::uint32_t begin = (word & 0x3FFFF) * 4;
		const std::size_t at = (word >> 22) & 0x3FF;

		if (at >= total)
			continue;

		const auto insns = extent(at);
		if (rva >= begin && rva < begin + insns * 4)
			return std::make_pair(at, (rva - begin) / 4);
	}

	return std::nullopt;
}








bool apply_packed(addr_space& mem, const std::uint32_t packed, unwind_context& ctx)
{
	const std::uint32_t reg_f      = (packed >> 13) & 0x07;
	const std::uint32_t reg_i      = (packed >> 16) & 0x0F;
	const std::uint32_t h          = (packed >> 20) & 0x01;
	const std::uint32_t cr         = (packed >> 21) & 0x03;
	const std::uint64_t frame_size = ((packed >> 23) & 0x1FF) * 16ull;

	const std::uint32_t fp_count = reg_f ? reg_f + 1 : 0;
	const bool chained = (cr == 0b10 || cr == 0b11);
	const bool lr_saved = (cr == 0b01);

	auto load = [&](const addr_t off) { return mem.read_mem<addr_t>(ctx.sp + off); };

	addr_t area;

	if (chained)
	{
		ctx.gp[reg_fp] = load(0);
		ctx.gp[reg_lr] = load(8);
		area = 0x10;
	}
	else
	{
		std::uint64_t saved = 8ull * (reg_i + (lr_saved ? 1 : 0) + fp_count) + (h ? 64ull : 0ull);
		saved = (saved + 15) & ~std::uint64_t{15};

		if (saved > frame_size)
		{
			LOG_WARN("arm64 packed unwind: saved area 0x{:X} exceeds frame 0x{:X}", saved, frame_size);
			return false;
		}

		area = frame_size - saved;
	}

	for (std::uint32_t k = 0; k < reg_i; ++k)
		ctx.gp[19 + k] = load(area + 8ull * k);

	if (lr_saved)
		ctx.gp[reg_lr] = load(area + 8ull * reg_i);

	const addr_t fp_at = area + 8ull * (reg_i + (lr_saved ? 1 : 0));
	for (std::uint32_t k = 0; k < fp_count && k < unwind_context::max_fp; ++k)
		ctx.fp_regs[k] = load(fp_at + 8ull * k);

	ctx.sp += frame_size;

	
	return true;
}

} 

unwind_context arm64_unwinder::context_from_vcpu(vcpu& cpu)
{
	unwind_context ctx{};
	ctx.pc = cpu.pc();
	ctx.sp = cpu.sp();

	for (int i = 0; i < 31; ++i)
		ctx.gp[i] = cpu.reg(arm64::x0 + i);

	return ctx;
}

std::optional<arm64_function_entry> arm64_unwinder::lookup_function_entry(
	const proc_module& mod, const addr_t pc)
{
	const auto* img = mod.pe();
	if (!img)
		return std::nullopt;

	const auto& exc = img->nt_hdrs()->optional_hdr.data_dirs.exception;
	if (!exc.used())
		return std::nullopt;

	const auto* base = img->as<const std::uint8_t*>();
	const auto* funcs = reinterpret_cast<const pe::runtime_function_arm64*>(base + exc.virtual_address);
	const std::uint32_t count = exc.size / sizeof(pe::runtime_function_arm64);
	const auto rva = static_cast<std::uint32_t>(pc - mod.addr);

	std::uint32_t lo = 0, hi = count;

	while (lo < hi)
	{
		const auto mid = lo + (hi - lo) / 2;
		if (funcs[mid].begin_address <= rva)
			lo = mid + 1;
		else
			hi = mid;
	}

	if (lo == 0)
		return std::nullopt;

	const auto& entry = funcs[lo - 1];

	arm64_function_entry out{};
	out.begin_rva = entry.begin_address;
	out.unwind_data = entry.unwind_data;

	
	const std::uint32_t flag = entry.unwind_data & 3;
	out.packed = flag != 0;

	if (out.packed)
	{
		out.length = ((entry.unwind_data >> 2) & 0x7FF) * 4;
	}
	else
	{
		const auto* words = reinterpret_cast<const std::uint32_t*>(base + entry.unwind_data);
		out.length = (words[0] & 0x3FFFF) * 4;
	}

	if (rva >= out.begin_rva + out.length)
		return std::nullopt;

	return out;
}

bool arm64_unwinder::unwind_frame(
	addr_space& mem, const proc_module& mod,
	unwind_context& ctx, unwind_result& result)
{
	result = {};

	const auto func = lookup_function_entry(mod, ctx.pc);

	if (!func)
	{
		result.establisher_frame = ctx.sp;
		ctx.pc = ctx.gp[reg_lr];
		return ctx.pc != 0;
	}

	result.establisher_frame = ctx.sp;

	
	if (ctx.pc == mod.addr + func->begin_rva)
	{
		ctx.pc = ctx.gp[reg_lr];
		return ctx.pc != 0;
	}

	if (func->packed)
	{
		if (!apply_packed(mem, func->unwind_data, ctx))
			return false;

		ctx.pc = ctx.gp[reg_lr];
		return ctx.pc != 0;
	}

	const auto* img_base = mod.pe()->as<const std::uint8_t*>();
	const auto hdr = parse_xdata(img_base, func->unwind_data);

	if (!hdr)
		return false;

	const auto rva_in_func = static_cast<std::uint32_t>(ctx.pc - mod.addr) - func->begin_rva;
	const std::size_t total = hdr->code_words * 4;
	std::size_t start = 0;

	if (const auto epi = find_epilog(*hdr, rva_in_func, total))
	{
		start = epi->first;
		for (std::uint32_t k = 0; k < epi->second && start < total; ++k)
			start += code_len(hdr->codes[start]);
	}

	code_replayer replayer(mem, ctx);
	if (!replayer.run(hdr->codes + start, total - start))
		return false;

	if (hdr->exception_data)
	{
		const std::uint32_t handler_rva = hdr->after_codes[0];
		result.handler = mod.addr + handler_rva;
		result.handler_data = mod.addr +
			static_cast<addr_t>(reinterpret_cast<const std::uint8_t*>(hdr->after_codes + 1) - img_base);
	}

	ctx.pc = ctx.gp[reg_lr];
	return ctx.pc != 0;
}

} 

#endif 
