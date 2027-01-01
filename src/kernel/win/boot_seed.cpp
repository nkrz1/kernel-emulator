#include "boot_seed.hpp"
#include "win_kernel.hpp"
#include "process_params.hpp"
#include "../../util/log.hpp"

#include <string>
#include <tuple>










namespace
{

constexpr std::string_view control_key = "system/currentcontrolset/control";

}

void win::seed_registry(win_kernel_state& state)
{
	auto& reg = state.reg;

	static_cast<void>(reg.create_key(control_key));

	
	reg.create_key(std::string(control_key) + "/ci")->set_dword("Protected", 0);

	static_cast<void>(reg.create_key(std::string(control_key) + "/wmi/restrictions"));

	
	static_cast<void>(reg.create_key(
		std::string(control_key) + "/securityproviders/schannel/messaging"));

	
	
	reg.create_key(std::string(control_key) + "/session manager/segment heap")
		->set_dword("Enabled", 0);

	reg.create_key(std::string(control_key))
		->set_string("SystemStartOptions", u"NOEXECUTE=OPTIN");

	
	
	{
		const auto ver = reg.create_key("software/microsoft/windows nt/currentversion");
		const auto build = std::to_string(state.nt_build_number);

		ver->set_string("CurrentBuildNumber", build);
		ver->set_string("CurrentVersion", "6.3");
		ver->set_string("ProductName", "Windows 10 Pro");
		ver->set_string("BuildLab", build + ".amd64fre.vb_release.191206-1406");
		ver->set_string("SystemRoot", std::string(windows_dir_narrow));
	}

	
	
	for (const std::string_view store : {
		"software/microsoft/systemcertificates/root/certificates",
		"software/microsoft/systemcertificates/authroot/certificates",
		"software/microsoft/systemcertificates/authroot/autoupdate",
		"software/microsoft/systemcertificates/ca/certificates",
		"software/microsoft/systemcertificates/flightroot/certificates",
	})
	{
		static_cast<void>(reg.create_key(store));
	}

	
	static_cast<void>(reg.create_key("system/currentcontrolset/enum/pci"));
	static_cast<void>(reg.create_key("system/currentcontrolset/enum/display"));

	
	
	static_cast<void>(reg.create_key("system/currentcontrolset/services"));
	static_cast<void>(reg.create_key("hardware/devicemap"));

	
	for (const std::string_view path : {
		"system/currentcontrolset/control/wpprecorder",
		"system/currentcontrolset/control/filesystem",
		"system/currentcontrolset/control/wdf/kmdf/diagnostics",
		"system/currentcontrolset/control/wdf/kmdf/kmdflibrary/versions",
		"system/currentcontrolset/control/computername/computername",
		"system/currentcontrolset/services/mslldp/parameters",
		"system/currentcontrolset/control/minint",
		"system/currentcontrolset/control/productoptions",
		"system/currentcontrolset/control/storage",
		"system/currentcontrolset/control/storport",
		"system/currentcontrolset/control/storport/atadeviceidmappings",
		"system/currentcontrolset/control/storport/enclosureidmappings",
		"system/currentcontrolset/control/storport/nvmeauthkeys",
		"system/currentcontrolset/control/storport/verifier",
		"system/currentcontrolset/control/updateos",
		"system/currentcontrolset/control/policies",
		"system/currentcontrolset/control/power",
		"system/currentcontrolset/control/lsa",
		"system/currentcontrolset/control/classpnp",
		"system/currentcontrolset/control/arbiters",
		"system/currentcontrolset/control/session manager/memory management",
		"system/currentcontrolset/control/session manager/memory management/prefetchparameters",
		"system/currentcontrolset/policies",
		"system/setup",
		"system/currentcontrolset/services/netbios/linkage",
		"system/currentcontrolset/services/netbios/parameters",
		"system/currentcontrolset/services/netbt/linkage",
		"system/currentcontrolset/services/netbt/parameters",
		"system/currentcontrolset/services/wdfldr/parameters",
		"system/currentcontrolset/services/bfe",
		"system/currentcontrolset/services/bfe/parameters",
		"system/currentcontrolset/services/portcls/parameters",
		"system/currentcontrolset/services/mup/parameters",
		"system/currentcontrolset/services/mrxdav/parameters",
		"software/policies/microsoft/windows/networkprovider",
		"software/policies/microsoft/windows/networkprovider/hardenedpaths",
		"system/currentcontrolset/control/networkprovider/order",
		"system/currentcontrolset/control/networkprovider/providerorder",
		"system/currentcontrolset/services/lanmanworkstation/parameters",
		"system/currentcontrolset/services/lanmanserver/parameters",
		"system/currentcontrolset/services/hidusb/parameters",
		"system/currentcontrolset/services/pci/parameters",
		"system/currentcontrolset/services/tcpip/parameters",
		"system/currentcontrolset/services/vhdmp/parameters",
		"system/currentcontrolset/services/wcifs/parameters",
		"system/currentcontrolset/services/uaspstor/parameters",
		"system/currentcontrolset/services/bindflt/parameters",
		"system/currentcontrolset/services/hdaudio/parameters",
		"system/currentcontrolset/services/ipfltdrv/parameters",
		"system/currentcontrolset/services/kbdclass/parameters",
		"system/currentcontrolset/services/mouhid/parameters",
		"system/currentcontrolset/control/nmr/providers/{2227e803-8d8b-11d4-abad-009027719e09}",
		"system/currentcontrolset/control/nmr/providers/{2227e804-8d8b-11d4-abad-009027719e09}",
		"system/currentcontrolset/control/nmr/providers/{2227e806-8d8b-11d4-abad-009027719e09}",
		"system/currentcontrolset/control/nmr/providers/{2227e80b-8d8b-11d4-abad-009027719e09}",
		"system/currentcontrolset/control/nmr/providers/{2227e815-8d8b-11d4-abad-009027719e09}",
		"system/currentcontrolset/control/nsi/{eb004a00-9b1a-11d4-9123-0050047759bc}/7",
		"system/currentcontrolset/control/nsi/{eb004a00-9b1a-11d4-9123-0050047759bc}/10",
		"system/currentcontrolset/control/nsi/{eb004a01-9b1a-11d4-9123-0050047759bc}/10",
		"system/currentcontrolset/control/nsi/{eb004a09-9b1a-11d4-9123-0050047759bc}/0",
		"hardware/description/system",
		"hardware/description/system/centralprocessor/0",
	})
	{
		static_cast<void>(reg.create_key(path));
	}

	reg.create_key("system/currentcontrolset/services/netbios/parameters")
		->set_dword("MaxLana", 254);

	reg.create_key("system/currentcontrolset/control/computername/computername")
		->set_string("ComputerName", u"KERNEMUL");
	reg.create_key("system/currentcontrolset/services/mslldp/parameters")
		->set_string("ChassisId", u"KERNEMUL");

	
	for (const auto& [component, version, service] : {
		std::tuple{"kmdflibrary", "1", u"Wdf01000"},
		std::tuple{"ucx", "1", u"Ucx01000"},
		std::tuple{"netadaptercx", "2", u"netadaptercx"},
		std::tuple{"ucmcx", "1", u"UcmCx"},
		std::tuple{"ucmucsicx", "1", u"UcmUcsiCx"},
		std::tuple{"gpioclx", "1", u"msgpioclx"},
		std::tuple{"spbcx", "1", u"SpbCx"},
		std::tuple{"hidspicx", "1", u"HidSpiCx"},
		std::tuple{"ufx", "1", u"ufx01000"},
		std::tuple{"windowstrustedrt", "1", u"WindowsTrustedRT"},
	})
	{
		const auto path = std::string(control_key) + "/wdf/kmdf/" + component +
			"/versions/" + version + "/1";
		reg.create_key(path)->set_string("Service", service);
	}

	LOG_INFO("registry: seeded boot state, build {}", state.nt_build_number);
}

void win::seed_filesystem(win_kernel_state& state)
{
	auto& fs = state.fs;

	
	
	
	for (const std::string_view dir : {
		"c:/windows",
		"c:/windows/system32",
		"c:/windows/system32/drivers",
		"c:/windows/system32/catroot",
		"c:/windows/inf",
		"c:/windows/temp",
		"c:/windows/prefetch",
	})
	{
		fs.create_directory(dir);
	}

	
	
	
	
	for (int i = 0; i <= 5; ++i)
		static_cast<void>(fs.create("physicaldrive" + std::to_string(i)));

	LOG_INFO("filesystem: seeded boot directories and devices");
}
