using System.Runtime.InteropServices;

namespace ScanBMC.Core;

/// <summary>跨平台运行时适配（Unix 文件描述符上限提升与并发保护）。</summary>
public static class PlatformRuntime
{
    private const int MacOsRlimitNofile = 8;
    private const int LinuxRlimitNofile = 7;
    private const ulong MacOsMaxOpenFilesCap = 10240;

    [StructLayout(LayoutKind.Sequential)]
    private struct RLimit
    {
        public ulong Soft;
        public ulong Hard;
    }

    [DllImport("libc", EntryPoint = "getrlimit", SetLastError = true)]
    private static extern int GetRlimit(int resource, out RLimit rlim);

    [DllImport("libc", EntryPoint = "setrlimit", SetLastError = true)]
    private static extern int SetRlimit(int resource, in RLimit rlim);

    private static bool IsSupportedUnix64 =>
        (OperatingSystem.IsMacOS() || OperatingSystem.IsLinux()) && IntPtr.Size == 8;

    private static int RlimitNoFileResource =>
        OperatingSystem.IsMacOS() ? MacOsRlimitNofile : LinuxRlimitNofile;

    /// <summary>获取当前进程的文件描述符软上限；Windows 或异常时返回 null。</summary>
    public static int? GetFileDescriptorSoftLimit()
    {
        if (!IsSupportedUnix64)
            return null;

        try
        {
            if (GetRlimit(RlimitNoFileResource, out var limit) != 0)
                return null;
            return (int)Math.Min(limit.Soft, int.MaxValue);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>在 macOS / Linux 上尝试提升进程 RLIMIT_NOFILE 软上限，避免默认 256 导致高并发 Socket 耗尽。</summary>
    public static bool TryRaiseFileDescriptorLimit(int desired = 4096)
    {
        if (!IsSupportedUnix64 || desired <= 0)
            return false;

        try
        {
            int resource = RlimitNoFileResource;
            if (GetRlimit(resource, out var limit) != 0)
                return false;

            if (limit.Soft >= (ulong)desired)
                return true;

            ulong cap = OperatingSystem.IsMacOS()
                ? Math.Min(limit.Hard, MacOsMaxOpenFilesCap)
                : limit.Hard;
            ulong target = Math.Min((ulong)desired, cap);

            if (target <= limit.Soft)
                return false;

            var updated = new RLimit { Soft = target, Hard = limit.Hard };
            return SetRlimit(resource, in updated) == 0;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>结合系统文件描述符上限计算安全并发数。</summary>
    public static int GetSafeConcurrency(int requested)
    {
        int clamped = Math.Max(1, requested);
        int? softLimit = GetFileDescriptorSoftLimit();
        if (softLimit is not int fdLimit)
            return clamped;

        if (fdLimit <= 80)
            return Math.Min(clamped, Math.Max(1, fdLimit / 2));

        if (fdLimit < clamped + 64)
            return Math.Max(16, Math.Min(clamped, fdLimit - 64));

        return clamped;
    }
}
