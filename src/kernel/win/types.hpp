#pragma once


#include "../../target.hpp"

#if defined(KERNEMUL_ARCH_ARM64)
	#include "types_arm64.hpp"
#else
	#include "types_x64.hpp"
#endif
