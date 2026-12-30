#include "arch.hpp"
#include "../emu.hpp"

namespace arm64
{

addr_t arch::ret_addr(vcpu& cpu) const
{
	return cpu.reg(lr);
}

addr_t arch::peek_ret_addr(vcpu& cpu) const
{
	return cpu.reg(lr);
}

void arch::set_ret_addr(vcpu& cpu, const addr_t addr) const
{
	cpu.reg(lr, addr);
}

std::span<const reg_t> arch::regs() const
{
	
	static constexpr reg_t regs[] = {
		x0,  x1,  x2,  x3,  x4,  x5,  x6,  x7,
		x8,  x9,  x10, x11, x12, x13, x14, x15,
		x16, x17, x18, x19, x20, x21, x22, x23,
		x24, x25, x26, x27, x28, x29, x30,
		arm64::sp, arm64::pc, pstate, tpidr_el0,
		q0,  q1,  q2,  q3,  q4,  q5,  q6,  q7,
		q8,  q9,  q10, q11, q12, q13, q14, q15,
		q16, q17, q18, q19, q20, q21, q22, q23,
		q24, q25, q26, q27, q28, q29, q30, q31,
	};
	return regs;
}

std::size_t arch::reg_size(const reg_t r) const
{
	if (r >= q0 && r <= q31) return sizeof(vec_t);
	return sizeof(std::uint64_t);
}

void arch::init_vcpu(vcpu& cpu)
{
	
	
	constexpr std::uint64_t scr_ns = 1ull << 0, scr_res1 = 3ull << 4, scr_rw = 1ull << 10;
	cpu.reg(scr_el3, scr_ns | scr_res1 | scr_rw);

	
	cpu.reg(hcr_el2, 1ull << 31);

	constexpr std::uint64_t pstate_el1h = 0x5;
	constexpr std::uint64_t pstate_daif = 0xFull << 6;
	cpu.reg(pstate, pstate_el1h | pstate_daif);

	
	auto cpacr = cpu.reg(cpacr_el1);
	cpacr |= (0b11ull << 20);
	cpu.reg(cpacr_el1, cpacr);
}

cpu_exception arch::intr_to_excp(const int vector) const
{
	
	switch (vector)
	{
	case 1:  return cpu_exception::illegal_instruction; 
	case 3:  return cpu_exception::page_fault;          
	case 4:  return cpu_exception::page_fault;          
	case 7:  return cpu_exception::breakpoint;          
	default: return cpu_exception::other;
	}
}

addr_t arch::fault_addr(vcpu& cpu) const
{
	return cpu.reg(far_el1);
}

}
