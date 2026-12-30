#pragma once
#include "../../target.hpp"

#if !defined(KERNEMUL_ARCH_ARM64)

class x86_unicorn_emu;

namespace x86
{




void install_cpu_identity(x86_unicorn_emu& emu);

}

#endif
