#pragma once





#include "emu.hpp"

#include <cstddef>
#include <memory>

std::shared_ptr<emu> make_guest_emu(std::shared_ptr<mmu> mem, std::shared_ptr<calling_conv> conv);

#if defined(KERNEMUL_HAS_WHP)
	
	inline constexpr std::size_t vcpu_count = 1;
#else
	inline constexpr std::size_t vcpu_count = 4;
#endif
