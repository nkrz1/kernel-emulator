#pragma once

struct win_kernel_state;
struct proc_module;
struct addr_space;

namespace modules
{
	
	void register_ntoskrnl(win_kernel_state& state, proc_module& mod);

	
	
	
	void init_ntoskrnl_globals(win_kernel_state& state, proc_module& mod);

	
	
	
	void init_pfn_database(addr_space& space);
}
