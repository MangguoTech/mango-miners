//! Safe Linux `/dev/cpu/*/msr` hardware prefetcher tuner for RandomX with automatic Drop restore.

/// RAII guard restoring modified MSR registers when dropped.
pub struct MsrGuard {
    #[allow(dead_code)]
    saved: Vec<(usize, u32, u64)>,
}

impl Drop for MsrGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        linux_msr::restore_saved(&self.saved);
    }
}

/// Applies RandomX MSR hardware prefetcher tuning when supported (Linux root with `/dev/cpu/*/msr`).
/// Returns `Ok(Some(guard))` if MSRs were applied, `Ok(None)` if unavailable or skipped.
pub fn apply_randomx_msr(enabled: bool, cpus: &[usize]) -> MsrGuard {
    if !enabled {
        return MsrGuard { saved: Vec::new() };
    }
    #[cfg(target_os = "linux")]
    {
        return MsrGuard {
            saved: linux_msr::apply(cpus),
        };
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cpus;
        MsrGuard { saved: Vec::new() }
    }
}

#[cfg(target_os = "linux")]
mod linux_msr {
    use std::fs::OpenOptions;
    use std::os::unix::fs::FileExt;

    #[derive(Debug, Clone, Copy)]
    struct MsrOp {
        reg: u32,
        value: u64,
        mask: u64,
    }

    const INTEL_OPS: &[MsrOp] = &[MsrOp {
        reg: 0x0000_01a4,
        value: 0x0f,
        mask: 0x0f,
    }];

    // AMD Zen3/Zen4/Zen5 (family 0x19 / 0x1A) documented RandomX prefetcher disable bits.
    const AMD_ZEN3_OPS: &[MsrOp] = &[
        MsrOp {
            reg: 0xc001_1020,
            value: 0x0004_4800_0000_0000,
            mask: 0x0004_4800_0000_0000,
        },
        MsrOp {
            reg: 0xc001_1021,
            value: 0x001c_0002_0000_0040,
            mask: 0x001c_0002_0000_0040,
        },
        MsrOp {
            reg: 0xc001_1022,
            value: 0xc000_0004_0157_0000,
            mask: 0xc000_0004_0157_0000,
        },
        MsrOp {
            reg: 0xc001_102b,
            value: 0x0000_2000_cc10_0000,
            mask: 0x0000_2000_cc10_0000,
        },
    ];

    const AMD_ZEN1_ZEN2_OPS: &[MsrOp] = &[
        MsrOp {
            reg: 0xc001_1020,
            value: 0x0,
            mask: 0x0000_0000_0000_0000,
        },
        MsrOp {
            reg: 0xc001_1021,
            value: 0x0000_0000_0000_0040,
            mask: 0x0000_0000_0000_0040,
        },
        MsrOp {
            reg: 0xc001_1022,
            value: 0x0151_0000,
            mask: 0x0151_0000,
        },
        MsrOp {
            reg: 0xc001_102b,
            value: 0x0000_2000_cc16_0000,
            mask: 0x0000_2000_cc16_0000,
        },
    ];

    fn detect_ops() -> Option<(&'static str, &'static [MsrOp])> {
        let info = std::fs::read_to_string("/proc/cpuinfo").ok()?;
        let mut vendor = None;
        let mut family = None;
        for line in info.lines() {
            if let Some(rest) = line.strip_prefix("vendor_id") {
                vendor = rest.split_once(':').map(|(_, v)| v.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("cpu family") {
                family = rest
                    .split_once(':')
                    .and_then(|(_, v)| v.trim().parse::<u32>().ok());
            }
            if line.trim().is_empty() && vendor.is_some() {
                break;
            }
        }
        match vendor.as_deref() {
            Some("GenuineIntel") => Some(("Intel", INTEL_OPS)),
            Some("AuthenticAMD") => match family {
                Some(0x19) | Some(0x1a) => Some(("AMD Zen3/4/5", AMD_ZEN3_OPS)),
                Some(0x17) => Some(("AMD Zen1/2", AMD_ZEN1_ZEN2_OPS)),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn apply(cpus: &[usize]) -> Vec<(usize, u32, u64)> {
        let Some((preset_name, ops)) = detect_ops() else {
            return Vec::new();
        };

        let target_cpus: Vec<usize> = if cpus.is_empty() {
            vec![0]
        } else {
            cpus.to_vec()
        };

        let mut saved = Vec::new();
        let mut first_err: Option<String> = None;
        let mut applied_cpus = 0usize;

        for &cpu in &target_cpus {
            let path = format!("/dev/cpu/{cpu}/msr");
            let file = match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(f) => f,
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(format!("{path}: {e}"));
                    }
                    continue;
                }
            };

            let mut cpu_ok = false;
            for op in ops {
                if op.mask == 0 {
                    continue;
                }
                let mut buf = [0u8; 8];
                if let Err(e) = file.read_exact_at(&mut buf, op.reg as u64) {
                    if first_err.is_none() {
                        first_err = Some(format!("{path} read {:#x}: {e}", op.reg));
                    }
                    continue;
                }
                let orig = u64::from_le_bytes(buf);
                let next = (orig & !op.mask) | (op.value & op.mask);
                if next == orig {
                    cpu_ok = true;
                    continue;
                }
                if let Err(e) = file.write_all_at(&next.to_le_bytes(), op.reg as u64) {
                    if first_err.is_none() {
                        first_err = Some(format!("{path} write {:#x}: {e}", op.reg));
                    }
                    continue;
                }
                saved.push((cpu, op.reg, orig));
                cpu_ok = true;
            }
            if cpu_ok {
                applied_cpus += 1;
            }
        }

        if applied_cpus > 0 {
            println!(
                "[MSR] Applied {preset_name} RandomX preset across {applied_cpus}/{} CPUs ({} register writes)",
                target_cpus.len(),
                saved.len()
            );
        } else if let Some(err) = first_err {
            println!("[MSR] Skipped ({err})");
        }
        saved
    }

    pub fn restore_saved(saved: &[(usize, u32, u64)]) {
        for &(cpu, reg, orig) in saved.iter().rev() {
            let path = format!("/dev/cpu/{cpu}/msr");
            if let Ok(file) = OpenOptions::new().write(true).open(&path) {
                let _ = file.write_all_at(&orig.to_le_bytes(), reg as u64);
            }
        }
        if !saved.is_empty() {
            println!("[MSR] Restored {} MSR values cleanly", saved.len());
        }
    }
}
