#pragma once
#include "../addr_space.hpp"
#include <unordered_map>

namespace arm64
{
	union virt_addr
	{
		std::uint64_t val;
		struct
		{
			std::uint64_t offset : 12;
			std::uint64_t l3     : 9;
			std::uint64_t l2     : 9;
			std::uint64_t l1     : 9;
			std::uint64_t l0     : 9;
			std::uint64_t sign   : 16;
		};
	};

	constexpr std::uint64_t desc_valid  = 1ull << 0;
	constexpr std::uint64_t desc_table  = 1ull << 1;  
	constexpr std::uint64_t desc_af     = 1ull << 10; 
	constexpr std::uint64_t desc_sh_is  = 3ull << 8;  
	constexpr std::uint64_t desc_pxn    = 1ull << 53;
	constexpr std::uint64_t desc_uxn    = 1ull << 54;

	
	constexpr std::uint64_t desc_ap_el0 = 1ull << 6;
	constexpr std::uint64_t desc_ap_ro  = 1ull << 7;

	constexpr std::uint64_t desc_addr_mask = 0x0000'FFFF'FFFF'F000ull;

	struct addr_space : ::addr_space
	{
		addr_t alloc(std::size_t size, mem_prot prot) override;
		addr_t map_phys(addr_t pa, std::size_t size, mem_prot prot) override;

		
		addr_t ttbr_pa = 0;
		std::unordered_map<addr_t, addr_t> shadow;
		addr_t user_next_ = 0x10000;
		addr_t kernel_next_ = 0xFFFFF80000000000;
	};
}
