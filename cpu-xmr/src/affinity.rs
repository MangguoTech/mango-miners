//! Cgroup-safe physical-core-first CPU thread pinning (Linux `sched_getaffinity`/sysfs & Windows kernel32).

use std::collections::BTreeSet;

/// Parses a Linux sysfs/cpuset CPU list string (e.g. `"0,8"`, `"0-3"`, `"0,2-3,8"`)
/// into sorted, deduplicated logical CPU IDs.
#[allow(dead_code)]
pub fn parse_cpu_list(raw: &str) -> Vec<usize> {
    let mut set = BTreeSet::new();
    for part in raw.trim().split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = token.split_once('-') {
            if let (Ok(start), Ok(end)) = (start_s.trim().parse::<usize>(), end_s.trim().parse::<usize>()) {
                if start <= end && end.saturating_sub(start) <= 4096 {
                    for id in start..=end {
                        set.insert(id);
                    }
                }
            }
        } else if let Ok(id) = token.parse::<usize>() {
            set.insert(id);
        }
    }
    set.into_iter().collect()
}

/// Orders `allowed_cpus` so primary physical-core threads precede SMT/Hyper-Threading siblings,
/// strictly preserving the `allowed_cpus` mask (e.g. Docker/Kubernetes cgroup cpusets).
#[allow(dead_code)]
pub fn order_cpus_physical_first<F>(allowed_cpus: &[usize], mut siblings_lookup: F) -> Vec<usize>
where
    F: FnMut(usize) -> Vec<usize>,
{
    let allowed_set: BTreeSet<usize> = allowed_cpus.iter().copied().collect();
    if allowed_set.is_empty() {
        return Vec::new();
    }

    let mut assigned = BTreeSet::new();
    let mut groups: Vec<Vec<usize>> = Vec::new();

    for &cpu in &allowed_set {
        if assigned.contains(&cpu) {
            continue;
        }
        let mut group_set = BTreeSet::new();
        group_set.insert(cpu);
        for sib in siblings_lookup(cpu) {
            if allowed_set.contains(&sib) {
                group_set.insert(sib);
            }
        }
        let group: Vec<usize> = group_set.into_iter().collect();
        for &member in &group {
            assigned.insert(member);
        }
        groups.push(group);
    }

    let max_rank = groups.iter().map(Vec::len).max().unwrap_or(0);
    let mut ordered = Vec::with_capacity(allowed_set.len());
    for rank in 0..max_rank {
        for group in &groups {
            if let Some(&cpu) = group.get(rank) {
                ordered.push(cpu);
            }
        }
    }
    ordered
}

/// Discovers the process's allowed logical CPUs ordered physical-core-first.
pub fn discover_ordered_cpus() -> Result<Vec<usize>, String> {
    platform::discover_ordered_cpus()
}

/// Pins the calling thread to `cpu_id`.
pub fn pin_current_thread(cpu_id: usize) -> Result<(), String> {
    platform::pin_current_thread(cpu_id)
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{order_cpus_physical_first, parse_cpu_list};
    use std::io;

    const CPU_SETSIZE: usize = 1024;
    const BITS_PER_WORD: usize = usize::BITS as usize;
    const CPU_SET_WORDS: usize = CPU_SETSIZE / BITS_PER_WORD;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CpuSet {
        bits: [usize; CPU_SET_WORDS],
    }

    impl CpuSet {
        fn zeroed() -> Self {
            Self {
                bits: [0usize; CPU_SET_WORDS],
            }
        }

        fn set(&mut self, cpu: usize) {
            if cpu < CPU_SETSIZE {
                self.bits[cpu / BITS_PER_WORD] |= 1usize << (cpu % BITS_PER_WORD);
            }
        }

        fn is_set(&self, cpu: usize) -> bool {
            if cpu < CPU_SETSIZE {
                (self.bits[cpu / BITS_PER_WORD] & (1usize << (cpu % BITS_PER_WORD))) != 0
            } else {
                false
            }
        }
    }

    extern "C" {
        fn sched_getaffinity(pid: i32, cpusetsize: usize, mask: *mut CpuSet) -> i32;
        fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const CpuSet) -> i32;
    }

    pub fn discover_ordered_cpus() -> Result<Vec<usize>, String> {
        let mut mask = CpuSet::zeroed();
        let rc = unsafe { sched_getaffinity(0, std::mem::size_of::<CpuSet>(), &mut mask) };
        if rc != 0 {
            return Err(format!(
                "sched_getaffinity failed: {}",
                io::Error::last_os_error()
            ));
        }

        let allowed: Vec<usize> = (0..CPU_SETSIZE).filter(|&c| mask.is_set(c)).collect();
        if allowed.is_empty() {
            return Err("sched_getaffinity returned empty CPU mask".to_string());
        }

        Ok(order_cpus_physical_first(&allowed, |cpu| {
            let path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
            match std::fs::read_to_string(&path) {
                Ok(content) => parse_cpu_list(&content),
                Err(_) => vec![cpu],
            }
        }))
    }

    pub fn pin_current_thread(cpu_id: usize) -> Result<(), String> {
        if cpu_id >= CPU_SETSIZE {
            return Err(format!(
                "CPU id {cpu_id} exceeds CPU_SETSIZE ({CPU_SETSIZE})"
            ));
        }
        let mut mask = CpuSet::zeroed();
        mask.set(cpu_id);
        let rc = unsafe { sched_setaffinity(0, std::mem::size_of::<CpuSet>(), &mask) };
        if rc != 0 {
            return Err(format!(
                "sched_setaffinity(cpu={cpu_id}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use super::order_cpus_physical_first;
    use std::ffi::c_void;
    use std::io;

    const RELATION_PROCESSOR_CORE: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;

    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetCurrentThread() -> *mut c_void;
        fn GetProcessAffinityMask(
            h_process: *mut c_void,
            lp_process_affinity_mask: *mut usize,
            lp_system_affinity_mask: *mut usize,
        ) -> i32;
        fn SetThreadAffinityMask(h_thread: *mut c_void, dw_thread_affinity_mask: usize) -> usize;
        fn GetLogicalProcessorInformationEx(
            relationship_type: u32,
            buffer: *mut u8,
            returned_length: *mut u32,
        ) -> i32;
    }

    fn discover_core_sibling_groups() -> Vec<Vec<usize>> {
        let mut len: u32 = 0;
        let _ = unsafe {
            GetLogicalProcessorInformationEx(RELATION_PROCESSOR_CORE, std::ptr::null_mut(), &mut len)
        };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if len == 0 || err != ERROR_INSUFFICIENT_BUFFER {
            return Vec::new();
        }
        let mut buf = vec![0u8; len as usize];
        let ok = unsafe {
            GetLogicalProcessorInformationEx(
                RELATION_PROCESSOR_CORE,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if ok == 0 {
            return Vec::new();
        }

        // SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX (x64):
        //   +0: DWORD Relationship
        //   +4: DWORD Size
        //   +8: PROCESSOR_RELATIONSHIP {
        //         BYTE Flags, EfficiencyClass, Reserved[20], WORD GroupCount;
        //         GROUP_AFFINITY GroupMask[GroupCount]; // sizeof(GROUP_AFFINITY) == 16 on x64
        //       }
        // GroupMask[0] starts at offset 8 + 24 = 32; first 8 bytes are KAFFINITY Mask, +8 WORD Group.
        let mut groups = Vec::new();
        let mut offset = 0usize;
        let limit = (len as usize).min(buf.len());
        while offset + 8 <= limit {
            let rel = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap());
            let size = u32::from_ne_bytes(buf[offset + 4..offset + 8].try_into().unwrap()) as usize;
            if size < 8 || offset + size > limit {
                break;
            }
            if rel == RELATION_PROCESSOR_CORE && size >= 48 {
                let group_count = u16::from_ne_bytes(buf[offset + 30..offset + 32].try_into().unwrap()) as usize;
                if group_count >= 1 && offset + 32 + 16 <= offset + size {
                    let mask = usize::from_ne_bytes(buf[offset + 32..offset + 32 + std::mem::size_of::<usize>()].try_into().unwrap());
                    let cpu_group = u16::from_ne_bytes(buf[offset + 40..offset + 42].try_into().unwrap());
                    if cpu_group == 0 && mask != 0 {
                        let cpus: Vec<usize> = (0..usize::BITS as usize)
                            .filter(|&bit| (mask & (1usize << bit)) != 0)
                            .collect();
                        if !cpus.is_empty() {
                            groups.push(cpus);
                        }
                    }
                }
            }
            offset += size;
        }
        groups
    }

    pub fn discover_ordered_cpus() -> Result<Vec<usize>, String> {
        let mut proc_mask: usize = 0;
        let mut sys_mask: usize = 0;
        let ok = unsafe {
            GetProcessAffinityMask(GetCurrentProcess(), &mut proc_mask, &mut sys_mask)
        };
        if ok == 0 {
            return Err(format!(
                "GetProcessAffinityMask failed: {}",
                io::Error::last_os_error()
            ));
        }
        let allowed: Vec<usize> = (0..usize::BITS as usize)
            .filter(|&bit| (proc_mask & (1usize << bit)) != 0)
            .collect();
        if allowed.is_empty() {
            return Err("GetProcessAffinityMask returned empty mask".to_string());
        }

        let groups = discover_core_sibling_groups();
        if groups.is_empty() {
            return Ok(allowed);
        }
        Ok(order_cpus_physical_first(&allowed, |cpu| {
            groups
                .iter()
                .find(|g| g.contains(&cpu))
                .cloned()
                .unwrap_or_else(|| vec![cpu])
        }))
    }

    pub fn pin_current_thread(cpu_id: usize) -> Result<(), String> {
        if cpu_id >= usize::BITS as usize {
            return Err(format!(
                "CPU id {cpu_id} exceeds Windows affinity mask width ({})",
                usize::BITS
            ));
        }
        let mask = 1usize << cpu_id;
        let prev = unsafe { SetThreadAffinityMask(GetCurrentThread(), mask) };
        if prev == 0 {
            return Err(format!(
                "SetThreadAffinityMask(cpu={cpu_id}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    pub fn discover_ordered_cpus() -> Result<Vec<usize>, String> {
        Err("CPU affinity pinning is not implemented on this OS".to_string())
    }

    pub fn pin_current_thread(_cpu_id: usize) -> Result<(), String> {
        Err("CPU affinity pinning is not implemented on this OS".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sysfs_cpulist_formats() {
        assert_eq!(parse_cpu_list("0,8\n"), vec![0, 8]);
        assert_eq!(parse_cpu_list("0-3"), vec![0, 1, 2, 3]);
        assert_eq!(parse_cpu_list("4, 0-1, 4, 7-8"), vec![0, 1, 4, 7, 8]);
        assert!(parse_cpu_list("").is_empty());
    }

    #[test]
    fn orders_physical_cores_first_across_smt_layouts() {
        // Layout 1: split SMT halves [0,4], [1,5], [2,6], [3,7]
        let allowed = vec![0, 1, 2, 3, 4, 5, 6, 7];
        let ordered = order_cpus_physical_first(&allowed, |cpu| match cpu % 4 {
            0 => vec![0, 4],
            1 => vec![1, 5],
            2 => vec![2, 6],
            _ => vec![3, 7],
        });
        assert_eq!(ordered, vec![0, 1, 2, 3, 4, 5, 6, 7]);

        // Layout 2: adjacent SMT pairs [0,1], [2,3], [4,5], [6,7]
        let ordered_adj = order_cpus_physical_first(&allowed, |cpu| {
            let base = cpu & !1;
            vec![base, base + 1]
        });
        assert_eq!(ordered_adj, vec![0, 2, 4, 6, 1, 3, 5, 7]);

        // Layout 3: cgroup subset [0, 2, 4, 5] with pairs [0,4], [1,5], [2,6], [3,7]
        // Physical cores 0, 2, 5 come first, then SMT sibling 4 of core 0.
        let cgroup_subset = vec![0, 2, 4, 5];
        let ordered_cgroup = order_cpus_physical_first(&cgroup_subset, |cpu| match cpu % 4 {
            0 => vec![0, 4],
            1 => vec![1, 5],
            2 => vec![2, 6],
            _ => vec![3, 7],
        });
        assert_eq!(ordered_cgroup, vec![0, 2, 5, 4]);
    }
}
