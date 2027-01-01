#pragma once
#include <span>
#include "../emu/calling_conv.hpp"
#include "../emu/emu.hpp"
#include "../util/log.hpp"
#include "process.hpp"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <optional>
#include <memory>
#include <mutex>
#include <thread>

class thread
{
public:
	using id_type = std::uint32_t;
	using clock = std::chrono::steady_clock;
	using time_point = clock::time_point;

	thread(const id_type id, std::shared_ptr<process> proc,
		   const addr_t start_addr, const addr_t stack_ptr,
		   vcpu& cpu)
		: id_(id), process_(std::move(proc)),
		  values_(cpu.arch()->regs().size())
	{
		save(cpu);

		const auto a = cpu.arch();
		const auto regs = a->regs();

		for (std::size_t i = 0; i < regs.size(); ++i)
		{
			if (regs[i] == a->pc()) values_[i].gp = start_addr;
			else if (regs[i] == a->sp()) values_[i].gp = stack_ptr;
		}
	}

	virtual ~thread() = default;

	virtual void save(vcpu& cpu)
	{
		const auto a = cpu.arch();
		const auto regs = a->regs();
		for (std::size_t i = 0; i < regs.size(); ++i)
			cpu.reg_read(regs[i], &values_[i], a->reg_size(regs[i]));
	}

	virtual void restore(vcpu& cpu) const
	{
		const auto a = cpu.arch();
		const auto regs = a->regs();
		for (std::size_t i = 0; i < regs.size(); ++i)
			cpu.reg_write(regs[i], &values_[i], a->reg_size(regs[i]));
	}

	void set_reg(vcpu& cpu, const reg_t r, const std::uint64_t value)
	{
		const auto regs = cpu.arch()->regs();
		for (std::size_t i = 0; i < regs.size(); ++i)
		{
			if (regs[i] == r) { values_[i].gp = value; return; }
		}
	}

	[[nodiscard]] std::uint64_t get_reg(vcpu& cpu, const reg_t r) const
	{
		const auto regs = cpu.arch()->regs();
		for (std::size_t i = 0; i < regs.size(); ++i)
		{
			if (regs[i] == r) return values_[i].gp;
		}
		return 0;
	}

	template <typename T>
	void set_reg_val(vcpu& cpu, const reg_t r, const T& value)
	{
		const auto regs = cpu.arch()->regs();
		for (std::size_t i = 0; i < regs.size(); ++i)
		{
			if (regs[i] == r) { std::memcpy(&values_[i], &value, sizeof(T)); return; }
		}
	}

	template <typename T>
	[[nodiscard]] T get_reg_val(vcpu& cpu, const reg_t r) const
	{
		static_assert(sizeof(T) <= sizeof(reg_val), "a banked register is kept in a reg_val");

		const auto regs = cpu.arch()->regs();
		for (std::size_t i = 0; i < regs.size(); ++i)
		{
			if (regs[i] == r)
			{
				T value{};
				std::memcpy(&value, &values_[i], sizeof(T));
				return value;
			}
		}
		return T{};
	}

	
	void sleep_for(const std::chrono::milliseconds ms) { sleep_until_ = clock::now() + ms; }
	[[nodiscard]] bool is_sleeping() const { return clock::now() < sleep_until_; }

	
	[[nodiscard]] virtual bool is_ready(vcpu&) { return started_ && !is_sleeping() && !finished_; }

	
	
	[[nodiscard]] virtual bool may_run() const { return started_ && !is_sleeping() && !finished_; }

	
	void start();
	[[nodiscard]] bool is_started() const noexcept { return started_; }
	[[nodiscard]] time_point sleep_until() const { return sleep_until_; }

	void finish() { finished_ = true; }
	[[nodiscard]] bool is_finished() const { return finished_; }

	[[nodiscard]] virtual bool is_user_mode() const { return false; }

	[[nodiscard]] id_type id() const noexcept { return id_; }
	[[nodiscard]] std::shared_ptr<process> proc() const noexcept { return process_; }

protected:
	id_type id_;
	std::shared_ptr<class process> process_;
	bool started_ = false;
	std::vector<reg_val> values_;

private:
	time_point sleep_until_{};
	bool finished_{false};
};

struct reg_view
{
	vcpu& cpu;
	
	thread* banked = nullptr;

	[[nodiscard]] std::uint64_t get(const reg_t r) const
	{
		return banked ? banked->get_reg(cpu, r) : cpu.reg(r);
	}

	void set(const reg_t r, const std::uint64_t value) const
	{
		if (banked)
			banked->set_reg(cpu, r, value);
		else
			cpu.reg(r, value);
	}

	
	
	template <typename T>
	void set_reg(const reg_t r, const T& value) const
	{
		if (banked)
			banked->set_reg_val(cpu, r, value);
		else
			cpu.reg(r, value);
	}

	template <typename T>
	[[nodiscard]] T get_reg(const reg_t r) const
	{
		return banked ? banked->get_reg_val<T>(cpu, r) : cpu.reg<T>(r);
	}

	[[nodiscard]] bool is_user() const
	{
		if (banked)
			return banked->is_user_mode();

		const auto curr = cpu.thread();
		return curr && curr->is_user_mode();
	}
};

class thread_scheduler
{
public:
	thread_scheduler() = default;

	std::shared_ptr<thread> create_thread(vcpu& cpu, const addr_t start_addr,
		std::shared_ptr<process> proc, thread::id_type id,
		std::span<const std::uint64_t> args = {})
	{
		auto space = proc->addr_space();
		const addr_t stack_base = space->alloc(process::default_stack_size, prot_rw | prot_supervisor);
		const addr_t stack_top = stack_base + process::default_stack_size - process::stack_reserve;
		auto t = std::make_shared<thread>(id, std::move(proc), start_addr, stack_top, cpu);

		enqueue(cpu, t, args);
		return t;
	}

	void enqueue(vcpu& cpu, std::shared_ptr<thread> t,
		const std::span<const std::uint64_t> args = {})
	{
		const auto& conv = *cpu.emu()->call_conv();

		conv.set_ret_addr(cpu, *t, t->proc()->thread_exit_addr());

		
		for (std::size_t i = 0; i < args.size(); ++i)
			conv.set_arg(cpu, *t, i, args[i]);

		{
			std::scoped_lock lock(mtx_);
			ready_queue_.push_back(std::move(t));
		}

		cv_.notify_one();
	}

	
	
	void wake()
	{
		cv_.notify_all();

		
		
		if (emu_)
			preempt_for_waiting(emu_->cpus());
	}

	
	void set_emu(class emu* const e) { emu_ = e; }

	
	
	
	void preempt_for_waiting(const std::span<const std::shared_ptr<vcpu>> cpus)
	{
		
		std::scoped_lock lock(mtx_);

		auto spare = std::ranges::count_if(ready_queue_,
			[](const auto& t) { return t->may_run(); });

		for (const auto& cpu : cpus)
		{
			if (spare <= 0)
				break;

			
			
			if (!cpu->thread())
				continue;

			cpu->try_stop();
			--spare;
		}
	}

	void remove(const thread::id_type id)
	{
		{
			std::scoped_lock lock(mtx_);
			std::erase_if(ready_queue_, [id](const auto& t) { return t->id() == id; });
		}

		cv_.notify_all();
	}

	void stop()
	{
		{
			std::scoped_lock lock(mtx_);
			stopped_ = true;
		}

		cv_.notify_all();
	}

	void reset()
	{
		std::scoped_lock lock(mtx_);
		stopped_ = false;
	}

	static void yield_current(vcpu& cpu)
	{
		cpu.stop();
	}

	static void sleep_current(vcpu& cpu, const std::chrono::milliseconds ms)
	{
		if (const auto t = cpu.thread())
			t->sleep_for(ms);

		yield_current(cpu);
	}

	
	void run(vcpu& cpu)
	{
		std::shared_ptr<thread> curr;

		for (;;)
		{
			curr = schedule(cpu, std::move(curr));

			if (!curr)
				break;

			cpu.run();

			
			if (!curr->is_finished())
				continue;

			curr->save(cpu);
			release(cpu);
			curr->proc()->terminate_thread(curr->id());
			curr = nullptr;
		}

		release(cpu);
	}

	std::shared_ptr<thread> schedule(vcpu& cpu, std::shared_ptr<thread> prev = nullptr)
	{
		std::unique_lock lock(mtx_);

		if (prev)
		{
			prev->save(cpu);
			cpu.set_thread(nullptr);
			ready_queue_.push_back(std::move(prev));
			cv_.notify_one();
		}

		for (;;)
		{
			if (stopped_ || nothing_left(cpu))
				return nullptr;

			if (const auto it = first_runnable(cpu); it != ready_queue_.end())
			{
				auto next = *it;
				ready_queue_.erase(it);

				
				cpu.set_thread(next);
				lock.unlock();

				resume(cpu, *next);
				return next;
			}

			
			if (const auto wake = next_wake())
				cv_.wait_until(lock, *wake);
			else
				cv_.wait(lock);
		}
	}

private:
	
	std::deque<std::shared_ptr<thread>>::iterator first_runnable(vcpu& cpu)
	{
		return std::ranges::find_if(ready_queue_,
			[&cpu](const auto& t) { return t->is_ready(cpu); });
	}

	
	std::optional<thread::time_point> next_wake() const
	{
		std::optional<thread::time_point> earliest;

		for (const auto& t : ready_queue_)
		{
			if (t->is_sleeping() && (!earliest || t->sleep_until() < *earliest))
				earliest = t->sleep_until();
		}

		return earliest;
	}

	
	static void resume(vcpu& cpu, const thread& t)
	{
		if (const auto space = t.proc()->addr_space(); cpu.curr_addr_space() != space)
			cpu.emu()->mem()->switch_to(cpu, space);

		t.restore(cpu);
	}

	void release(vcpu& cpu)
	{
		{
			std::scoped_lock lock(mtx_);
			cpu.set_thread(nullptr);
		}

		cv_.notify_all();
	}

	
	bool nothing_left(vcpu& cpu) const
	{
		if (!ready_queue_.empty())
			return false;

		for (const auto& c : cpu.emu()->cpus())
		{
			if (c->thread())
				return false;
		}

		return true;
	}

	std::deque<std::shared_ptr<thread>> ready_queue_;
	mutable std::mutex mtx_;
	std::condition_variable cv_;
	class emu* emu_ = nullptr;
	bool stopped_ = false;
};


inline void thread::start()
{
	started_ = true;

	
	
	if (const auto p = process_; p && p->scheduler())
		p->scheduler()->wake();
}
