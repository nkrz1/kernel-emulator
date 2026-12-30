#pragma once
#include "dispatcher.hpp"
#include "filesystem.hpp"
#include "win_obj_manager.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>


struct file_host final : win_object
{
	std::shared_ptr<win_file> file;
	std::string path;

	std::uint64_t position = 0;

	
	bool console = false;

	
	
	addr_t device_object = 0;
	addr_t file_object = 0;

	[[nodiscard]] bool is_device() const noexcept { return device_object != 0; }
};



struct device_host final : win_object
{
	addr_t driver_object = 0;

	
	std::string name;
};

struct symbolic_link_host final : win_object
{
	std::string target;
};





inline std::string object_namespace_key(const std::string_view name)
{
	return win_filesystem::normalize(name);
}

struct section_host final : win_object
{
	
	std::shared_ptr<win_file> file;
	std::string path;
	std::uint64_t size = 0;
	bool is_image = false;

	
	
	std::vector<std::uint8_t> image;
};

struct dispatcher_host final : win_object
{
	win::dispatcher_type type;
	std::string name;

	dispatcher_host(const win::dispatcher_type t, std::string n)
		: type(t), name(std::move(n)) {}
};

inline constexpr std::uint32_t sec_image = 0x01000000;


inline constexpr std::size_t section_body_size = 0x40;
inline constexpr std::size_t section_body_size_offset = 0x30;
