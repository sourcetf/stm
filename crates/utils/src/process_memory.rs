/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

//! 当前进程的内存占用。
//!
//! `memory-stats` 只实现了 windows / linux / android / macos / ios / freebsd，
//! 其余平台落到一个 `fn memory_stats() -> Option<MemoryStats> { None }` 的兜底
//! 模块——OpenBSD 就在其中，于是 `ServerMemory` 这个 gauge 永远是 0 B。
//! 这里给 OpenBSD 补一个 `sysctl(KERN_PROC_PID)` 的实现，其它平台仍然转给
//! `memory-stats`（Linux 走 /proc，FreeBSD 走 libutil 的 kinfo_getproc）。
//!
//! OpenBSD 侧的两个坑，都在 7.9 上实测过：
//!
//! * MIB 必须是 **6 段**：`CTL_KERN, KERN_PROC, KERN_PROC_PID, pid,
//!   sizeof(struct kinfo_proc), <结构体个数>`。FreeBSD 那套 4 段写法在
//!   OpenBSD 上直接 EINVAL；漏掉第六段则拿到 ENOMEM。`sysctl(3)` 的 man page
//!   只把第五/第六段一笔带过，很容易写错。
//! * 这个调用要 pledge 里的 `ps` 承诺，缺失时不是返回错误，而是**内核直接
//!   SIGABRT 整个进程**（实测退出码 134）。默认承诺集里有 `ps`；自定义
//!   `STALWART_PLEDGE` 漏掉它时由 `SandboxPaths::apply_pledge` 在启动阶段拒绝，
//!   免得运行 5 分钟后整台服务器被杀掉。
//!
//! `p_vm_map_size` 在 7.9 上恒为 0（字段在、没填），所以虚拟内存取
//! text+data+stack 三段之和，与 `ps` 的 VSZ 基本一致（实测 200 MB 映射时差
//! 0.05%）。

/// 当前进程的内存占用，单位字节。
#[derive(Debug, Clone, Copy)]
pub struct ProcessMemory {
    /// 常驻内存（RSS），对应 `ps` 的 RSS 列。
    pub physical_mem: u64,
    /// 虚拟内存大小，对应 `ps` 的 VSZ 列。
    pub virtual_mem: u64,
}

/// 采集当前进程的内存占用。拿不到时返回 `None`，调用方应保留上一次的值。
#[cfg(target_os = "openbsd")]
pub fn process_memory() -> Option<ProcessMemory> {
    let mut mib = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PID,
        i32::try_from(std::process::id()).ok()?,
        // 第五段是结构体大小、第六段是要返回的结构体个数。两个都必须给。
        i32::try_from(std::mem::size_of::<libc::kinfo_proc>()).ok()?,
        1,
    ];

    // SAFETY: `kinfo_proc` 是 #[repr(C)] 的纯 POD，全零是合法初值；长度参数
    // 传入的是它真实的大小，内核最多写一个结构体进去。
    let mut kp: libc::kinfo_proc = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::kinfo_proc>();

    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            u32::try_from(mib.len()).ok()?,
            (&raw mut kp).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }

    // 进程在 sysctl 之前刚好退出时内核返回 0 但不写结构体，长度会是 0。
    if len != std::mem::size_of::<libc::kinfo_proc>() {
        return None;
    }

    // SAFETY: sysconf 对合法名字总是返回正数。
    let page_size = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;

    let resident_pages = u64::try_from(kp.p_vm_rssize).ok()?;
    let mapped_pages = u64::try_from(kp.p_vm_tsize).ok()?
        + u64::try_from(kp.p_vm_dsize).ok()?
        + u64::try_from(kp.p_vm_ssize).ok()?;

    Some(ProcessMemory {
        physical_mem: resident_pages.checked_mul(page_size)?,
        virtual_mem: mapped_pages.checked_mul(page_size)?,
    })
}

#[cfg(not(target_os = "openbsd"))]
pub fn process_memory() -> Option<ProcessMemory> {
    memory_stats::memory_stats().map(|stats| ProcessMemory {
        physical_mem: stats.physical_mem as u64,
        virtual_mem: stats.virtual_mem as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 进程还活着，RSS 就一定有值且不该是 0——`ServerMemory` 恒为 0 正是这个
    /// 模块要修的 bug，所以这里直接断言非零。
    #[test]
    fn reports_non_zero_memory() {
        let stats = process_memory().expect("process memory is available on this platform");
        assert!(stats.physical_mem > 0, "{stats:?}");
        assert!(
            stats.physical_mem < 1 << 40,
            "RSS should be below 1 TiB, got {stats:?}"
        );
    }

    /// 分配并写满一块内存之后 RSS 必须变大。只有真能读到自己 RSS 的平台才有
    /// 意义，所以限 OpenBSD（其它平台的行为由 `memory-stats` 自己保证）。
    #[cfg(target_os = "openbsd")]
    #[test]
    fn tracks_allocation() {
        const BLOCK: u64 = 32 * 1024 * 1024;

        let before = process_memory().expect("rss");
        let block = vec![7u8; BLOCK as usize];
        let after = process_memory().expect("rss");

        assert!(
            after.physical_mem >= before.physical_mem + BLOCK,
            "RSS should grow by ~{BLOCK} bytes: {} -> {}",
            before.physical_mem,
            after.physical_mem
        );
        // 虚拟内存取的是 text+data+stack 三段之和：分配过之后必然非零。
        assert!(after.virtual_mem > 0, "{after:?}");
        std::hint::black_box(&block);
    }
}
