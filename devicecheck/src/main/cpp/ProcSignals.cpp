#include "ProcSignals.hpp"
#include "FileSignals.hpp"
#include "AttestationKeys.hpp"
#include "SignalIds.hpp"

#include <android/api-level.h>
#include <cstdlib>
#include <sched.h>
#include <sys/auxv.h>
#include <sys/system_properties.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <vector>

static std::string GetProp(const char* name)
{
    char value[PROP_VALUE_MAX];
    int length = __system_property_get(name, value);
    if (length <= 0) return std::string();

    return std::string(value, static_cast<size_t>(length));
}

static void AddProperty(Protocol::Builder& protocol, uint64_t fieldId, const char* name)
{
    protocol.AddString(fieldId, GetProp(name));
}

static uint32_t Crc32Names(const std::string& text)
{
    uint32_t crc = 0x811C9DC5u;
    for (char character : text)
    {
        crc ^= static_cast<uint8_t>(character);
        crc *= 16777619u;
    }
    return crc;
}

static void AddEnvironment(Protocol::Builder& protocol)
{
    extern char** environ;
    std::vector<uint8_t> combined;
    uint64_t count = 0;
    if (environ == nullptr)
    {
        protocol.AddUInt64(SignalIds::ENV_COUNT, 0);
        protocol.AddUInt64(SignalIds::ENV_HASH64, 0);
        return;
    }
    for (int index = 0; environ[index] != nullptr && index < 128; ++index)
    {
        std::string entry = environ[index];
        combined.insert(combined.end(), entry.begin(), entry.end());
        combined.push_back(0);
        ++count;
    }
    protocol.AddUInt64(SignalIds::ENV_COUNT, count);
    protocol.AddUInt64(SignalIds::ENV_HASH64, AttestationKeys::Hash64(combined));
}

static void AddLibraryDigest(Protocol::Builder& protocol)
{
    std::string maps = FileSignals::ReadFile("/proc/self/maps", 1024 * 1024);
    int count = 0;
    std::string names;
    size_t position = 0;
    while (position < maps.size())
    {
        size_t end = maps.find('\n', position);
        std::string line = maps.substr(position, end == std::string::npos ? std::string::npos : end - position);
        position = end == std::string::npos ? maps.size() : end + 1;

        size_t so = line.find(".so");
        if (so == std::string::npos)
        {
            continue;
        }
        size_t slash = line.rfind('/', so);
        if (slash == std::string::npos)
        {
            continue;
        }
        std::string name = line.substr(slash + 1, so - slash + 2);
        if (names.find(name + "\n") != std::string::npos)
        {
            continue;
        }
        names += name;
        names += '\n';
        ++count;
    }
    protocol.AddUInt64(SignalIds::MAPS_LIBRARY_COUNT, static_cast<uint64_t>(count));
    protocol.AddUInt64(SignalIds::MAPS_LIBRARY_NAMES_DIGEST, static_cast<uint64_t>(Crc32Names(names)));
}

#if defined(__aarch64__)
static void AddNativeHardwareSignals(Protocol::Builder& protocol)
{
    constexpr unsigned long CpuIdCapability = 1UL << 11;
    constexpr int MaxReportedCpus = 256;
    constexpr int SysfsFallbackCpus = 8;
    unsigned long caps = getauxval(AT_HWCAP);
    unsigned long caps2 = getauxval(AT_HWCAP2);
    uint64_t frequency = 0;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    Protocol::Builder report = Protocol::Create();
    report.AddUInt64(SignalIds::NATIVE_HARDWARE_CNTFRQ_HZ, frequency);
    report.AddUInt64(SignalIds::NATIVE_HARDWARE_HWCAP, caps);
    report.AddUInt64(SignalIds::NATIVE_HARDWARE_HWCAP2, caps2);
    cpu_set_t original;
    bool hasCpuIds = false;
    bool restored = true;
    auto appendCpu = [&](int cpu, uint64_t midr)
    {
        Protocol::Builder entry = Protocol::Create();
        entry.AddUInt64(SignalIds::NATIVE_HARDWARE_CPU_INDEX, static_cast<uint64_t>(cpu));
        entry.AddUInt64(SignalIds::NATIVE_HARDWARE_CPU_MIDR, midr);
        report.AddNested(SignalIds::NATIVE_HARDWARE_CPU, entry);
        hasCpuIds = true;
    };
    if ((caps & CpuIdCapability) && sched_getaffinity(0, sizeof(original), &original) == 0)
    {
        for (int cpu = 0; cpu < CPU_SETSIZE && cpu < MaxReportedCpus; ++cpu)
        {
            if (!CPU_ISSET(cpu, &original)) continue;
            cpu_set_t one;
            CPU_ZERO(&one);
            CPU_SET(cpu, &one);
            if (sched_setaffinity(0, sizeof(one), &one) != 0) continue;
            uint64_t midr;
            // Linux HWCAP_CPUID advertises EL0 MRS emulation for identification.
            asm volatile("mrs %0, midr_el1" : "=r"(midr));
            appendCpu(cpu, midr);
        }
        restored = sched_setaffinity(0, sizeof(original), &original) == 0;
    }
    if (!hasCpuIds)
    {
        for (int cpu = 0; cpu < SysfsFallbackCpus; ++cpu)
        {
            std::string path = "/sys/devices/system/cpu/cpu" + std::to_string(cpu) + "/regs/identification/midr_el1";
            std::string text = FileSignals::ReadFile(path.c_str(), 64);
            if (text.empty()) continue;
            char* end = nullptr;
            unsigned long long midr = std::strtoull(text.c_str(), &end, 0);
            if (end == text.c_str()) continue;
            appendCpu(cpu, midr);
        }
    }
    report.AddUInt64(SignalIds::NATIVE_HARDWARE_AFFINITY_RESTORED, restored ? 1 : 0);
    protocol.AddNested(SignalIds::NATIVE_HARDWARE_REPORT, report);
}
#endif

void ProcSignals::AddProcSignals(Protocol::Builder& protocol)
{
    struct utsname systemInfo;
    if (uname(&systemInfo) == 0)
    {
        protocol.AddString(SignalIds::UNAME_SYSNAME, systemInfo.sysname);
        protocol.AddString(SignalIds::UNAME_RELEASE, systemInfo.release);
        protocol.AddString(SignalIds::UNAME_VERSION, systemInfo.version);
        protocol.AddString(SignalIds::UNAME_MACHINE, systemInfo.machine);
    }

    protocol.AddUInt64(SignalIds::PROCESS_UID, static_cast<uint64_t>(getuid()));
    protocol.AddUInt64(SignalIds::PROCESS_PID, static_cast<uint64_t>(getpid()));
    protocol.AddUInt64(SignalIds::PROCESS_API_LEVEL, static_cast<uint64_t>(android_get_device_api_level()));
#if defined(__aarch64__)
    AddNativeHardwareSignals(protocol);
#endif
    AddEnvironment(protocol);
    AddLibraryDigest(protocol);

    AddProperty(protocol, SignalIds::PROP_FIRST_API_LEVEL, "ro.product.first_api_level");
    AddProperty(protocol, SignalIds::PROP_SECURITY_PATCH, "ro.build.version.security_patch");
    AddProperty(protocol, SignalIds::PROP_CPU_ABILIST, "ro.product.cpu.abilist");
    AddProperty(protocol, SignalIds::PROP_ISA_ARM, "ro.dalvik.vm.isa.arm");
    AddProperty(protocol, SignalIds::PROP_ISA_ARM64, "ro.dalvik.vm.isa.arm64");
    AddProperty(protocol, SignalIds::PROP_NATIVE_BRIDGE_EXEC, "ro.enable.native.bridge.exec");
    AddProperty(protocol, SignalIds::PROP_NATIVE_BRIDGE, "ro.dalvik.vm.native.bridge");
    AddProperty(protocol, SignalIds::PROP_OPENGLES_VERSION, "ro.opengles.version");
    AddProperty(protocol, SignalIds::PROP_PRODUCT_BOARD, "ro.product.board");
    AddProperty(protocol, SignalIds::PROP_SOC_MODEL, "ro.soc.model");
    AddProperty(protocol, SignalIds::PROP_SOC_MANUFACTURER, "ro.soc.manufacturer");
}
