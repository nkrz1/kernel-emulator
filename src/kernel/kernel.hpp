#pragma once
#include "process.hpp"
#include "map.hpp"
#include "thread_scheduler.hpp"
#include "../sym/symbol.hpp"
#include "../emu/emu.hpp"
#include "../emu/calling_conv.hpp"
#include "../util/log.hpp"
#include <atomic>
#include <chrono>
#include <exception>
#include <span>
#include <format>
#include <functional>
#include <filesystem>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <thread>
#include <vector>
#include <unordered_map>

using redirect_fn = std::function<void(vcpu&)>;

struct os_exception
{
	virtual ~os_exception() = default;
	virtual bool handle(vcpu& cpu, cpu_exception ex) = 0;
};

class os_emulator
{
public:
	explicit os_emulator(std::shared_ptr<emu> emu)
		: emu_(std::move(emu))
	{
		scheduler_.set_emu(emu_.get());

		emu_->hook_exception([this](vcpu& cpu, cpu_exception ex) {
			if (handle_exception(cpu, ex))
				return true;

			const auto t = cpu.thread();

			LOG_ERR("unhandled {} on cpu {}: nothing anywhere claimed it, so the "
				"machine stops here", to_string(ex), cpu.id());
			LOG_ERR("  pc      0x{:X}", cpu.pc());
			LOG_ERR("  address 0x{:X}", cpu.arch()->fault_addr(cpu));

			if (t)
				LOG_ERR("  thread  {} of process {}", t->id(), t->proc()->id());

			scheduler_.stop();
			cpu.stop();

			return false;
		});
	}

	virtual ~os_emulator() = default;

	emu& emu() { return *emu_; }
	thread_scheduler& scheduler() { return scheduler_; }
	std::shared_ptr<os_exception> excp() const { return excp_; }

	bool handle_exception(vcpu& cpu, cpu_exception ex)
	{
		return excp_ && excp_->handle(cpu, ex);
	}

	virtual std::shared_ptr<vcpu> add_vcpu() = 0;
	virtual std::shared_ptr<thread> create_kernel_thread(vcpu& cpu, addr_t start_addr) = 0;

	virtual void create_vcpus(const std::size_t count)
	{
		for (std::size_t i = 0; i < count; ++i)
			add_vcpu();
	}

	[[nodiscard]] std::span<const std::shared_ptr<vcpu>> cpus() const noexcept
	{
		return emu_->cpus();
	}

	static constexpr auto default_thread_runtime = std::chrono::milliseconds(50);

	
	
	
	
	void run_all(const std::chrono::milliseconds runtime = default_thread_runtime,
		const std::function<bool()>& stop_when = {})
	{
		scheduler_.reset();
		std::atomic<std::size_t> live{cpus().size()};
		std::vector<std::thread> hosts;
		hosts.reserve(cpus().size());

		for (const auto& cpu : cpus())
		{
			hosts.emplace_back([this, cpu, &live]
			{
				set_log_cpu(cpu.get());

				scheduler_.run(*cpu);
				--live;
			});
		}

		while (live.load())
		{
			std::this_thread::sleep_for(runtime);

			if (stop_when && stop_when())
			{
				scheduler_.stop();

				for (const auto& cpu : cpus())
					cpu->stop();

				break;
			}

			scheduler_.preempt_for_waiting(cpus());
		}

		for (auto& host : hosts)
			host.join();
	}

protected:
	std::shared_ptr<class emu> emu_;
	std::shared_ptr<os_exception> excp_;
	thread_scheduler scheduler_;
};

struct kernel_state
{
	virtual ~kernel_state() = default;

	virtual std::shared_ptr<process> create_process(std::string_view name) = 0;

	[[nodiscard]] class emu& emu() const noexcept { return *emu_; }


	std::shared_ptr<process> find_process(const process::id_type id)
	{
		std::shared_lock lock(proc_mtx_);
		const auto it = processes.find(id);
		return it != processes.end() ? it->second : nullptr;
	}

	[[nodiscard]] std::vector<std::pair<process::id_type, std::shared_ptr<process>>>
	process_list()
	{
		std::shared_lock lock(proc_mtx_);
		return { processes.begin(), processes.end() };
	}

	
	std::shared_ptr<thread> find_thread(const process::thread_id_type id)
	{
		std::shared_lock lock(proc_mtx_);

		for (const auto& [_, proc] : processes)
		{
			if (auto t = proc->find_thread(id))
				return t;
		}

		return nullptr;
	}

	std::shared_ptr<proc_module> map_redirect_module(process& proc, const std::string_view name,
		const std::span<const std::uint8_t> image, bool supervisor)
	{
		auto mod = krnl::map_img(proc, name, image, supervisor, true);

		if (!mod)
			return nullptr;

		hook_module_redirects(*mod);

		return mod;
	}

	static std::string name_at(const proc_module& mod, const addr_t addr)
	{
		if (const auto sym = mod.symbols.resolve(addr))
			return sym->format();

		return std::format("+0x{:X}", addr - mod.addr);
	}

	void hook_module_redirects(proc_module& mod)
	{
		auto* redirections = &redirections_;
		auto* m = &mod;
		auto a = emu_->arch();

		emu_->hook_code(mod.addr, mod.addr + mod.size - 1,
			[this, redirections, m, a](vcpu& cpu, addr_t addr, std::size_t)
			{
				const auto it = redirections->find(addr);

				if (it != redirections->end())
				{
					
					try
					{
						it->second(cpu);
					}
					catch (const std::exception& e)
					{
						THREAD_LOG_ERR("{}!{} faulted: {}", m->name,
							name_at(*m, addr), e.what());
					}

					
					if (cpu.pc() == addr)
						cpu.set_pc(a->ret_addr(cpu));

					return;
				}

				
				
				
				const auto fn = std::format("{}!{}", m->name, name_at(*m, addr));
				const auto caller = format_caller(cpu, a->peek_ret_addr(cpu));
				const auto args = format_call_args(cpu);

				THREAD_LOG_WARN("unimplemented {} called from {} ({}) -> returning 0",
					fn, caller, args);

				note_unimplemented_call(fn, caller);

				if (const auto conv = cpu.emu()->call_conv())
					conv->ret(cpu, std::uint64_t{0});

				cpu.set_pc(a->ret_addr(cpu));
			});
	}

	bool try_redirect(proc_module& mod, const std::string_view name, redirect_fn fn)
	{
		const auto addr = mod.find_symbol(name);

		if (!addr)
			return false;

		redirections_[*addr] = std::move(fn);

		return true;
	}

	void redirect(proc_module& mod, const std::string_view name, redirect_fn fn)
	{
		if (!try_redirect(mod, name, std::move(fn)))
			LOG_ERR("symbol '{}' not found in {}", name, mod.name);
	}

	template <typename F>
	void redirect(proc_module& mod, const std::string_view name, F&& fn)
	{
		redirect(mod, name, make_redirect(emu_->call_conv(), std::forward<F>(fn)));
	}

	[[nodiscard]] const redirect_fn* find_redirect(const addr_t addr) const
	{
		const auto it = redirections_.find(addr);
		return it != redirections_.end() ? &it->second : nullptr;
	}

	
	
	static std::string format_caller(const vcpu& cpu, const addr_t addr)
	{
		if (const auto sym = symbols::try_format_addr(cpu, addr))
			return *sym;

		return std::format("0x{:X}", addr);
	}

	
	
	static std::string format_call_args(vcpu& cpu)
	{
		std::string out;

		try
		{
			const auto conv = cpu.emu()->call_conv();

			if (!conv)
				return out;

			for (std::size_t i = 0; i < 6; ++i)
			{
				if (i)
					out += ", ";

				out += std::format("a{}=0x{:X}", i, conv->arg<std::uint64_t>(cpu, i));
			}
		}
		catch (const std::exception&)
		{
			if (!out.empty())
				out += ", ";

			out += "<unreadable>";
		}

		return out;
	}

	void note_unimplemented_call(const std::string& name, const std::string& caller)
	{
		std::scoped_lock lock(unimplemented_mtx_);

		auto& info = unimplemented_calls_[name];
		++info.count;
		info.last_caller = caller;
	}

	
	[[nodiscard]] std::string unimplemented_summary() const
	{
		std::scoped_lock lock(unimplemented_mtx_);

		std::string out;

		for (const auto& [name, info] : unimplemented_calls_)
			out += std::format("\n  {:>5}x  {}  (last caller: {})", info.count, name, info.last_caller);

		return out;
	}

	[[nodiscard]] std::size_t unimplemented_count() const
	{
		std::scoped_lock lock(unimplemented_mtx_);
		return unimplemented_calls_.size();
	}

protected:
	struct unimplemented_call_info
	{
		std::size_t count = 0;
		std::string last_caller;
	};

	std::shared_ptr<class emu> emu_;
	std::shared_mutex proc_mtx_;
	std::map<process::id_type, std::shared_ptr<process>> processes;
	std::unordered_map<addr_t, redirect_fn> redirections_;
	mutable std::mutex unimplemented_mtx_;
	std::map<std::string, unimplemented_call_info> unimplemented_calls_;
};
