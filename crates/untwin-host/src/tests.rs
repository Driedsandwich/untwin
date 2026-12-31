use std::cell::Cell;

use super::*;

#[derive(Default)]
struct FakeDevice {
    regions: Vec<Listed>,
    region_offsets: Vec<u64>,
    capacities: Vec<usize>,
    growth: usize,
    read_calls: Vec<(u64, usize)>,
    vanish_on_second_read: bool,
}

impl Device for FakeDevice {
    fn regions(&mut self, from: u64, entries: &mut [Listed]) -> io::Result<RegionPage> {
        self.region_offsets.push(from);
        let total = self.regions.len();
        let count = entries.len().min(total.saturating_sub(from as usize));
        entries[..count].copy_from_slice(&self.regions[from as usize..from as usize + count]);
        Ok(RegionPage {
            count: count as u64,
            total: total as u64,
        })
    }

    fn holds(&mut self, _layer: &Name, runs: &mut [Pages]) -> io::Result<HoldsReply> {
        self.capacities.push(runs.len());
        if self.capacities.len() <= self.growth {
            return Ok(HoldsReply {
                count: runs.len() as u64 + 17,
                failure: 0,
                needs_capacity: true,
            });
        }
        runs[0] = Pages {
            from: PAGE as u64,
            size: 2 * PAGE as u64,
        };
        Ok(HoldsReply {
            count: 1,
            failure: 0,
            needs_capacity: false,
        })
    }

    fn read(
        &mut self,
        _region: &Name,
        from: u64,
        buffer: &mut [u8],
        zeros: &mut [Pages],
    ) -> io::Result<ReadReply> {
        self.read_calls.push((from, buffer.len()));
        if self.vanish_on_second_read && self.read_calls.len() == 2 {
            return Ok(ReadReply {
                count: 0,
                failure: 2,
            });
        }
        // The device skips zero pages. Leave the caller's previous bytes in the first page.
        buffer[PAGE..].fill(0x42);
        zeros[0] = Pages {
            from,
            size: PAGE as u64,
        };
        Ok(ReadReply {
            count: 1,
            failure: 0,
        })
    }

    fn held(&mut self) -> io::Result<Held> {
        Ok(Held {
            regions: self.regions.len() as u64,
            ..Held::default()
        })
    }
}

struct FakeBackend<'a> {
    version: &'a str,
    device: Cell<Option<FakeDevice>>,
    opens: Cell<usize>,
}

impl Backend for FakeBackend<'_> {
    type Device = FakeDevice;

    fn abi_version(&self) -> io::Result<String> {
        Ok(self.version.to_owned())
    }

    fn open(&self) -> io::Result<Self::Device> {
        self.opens.set(self.opens.get() + 1);
        self.device
            .take()
            .ok_or_else(|| io::Error::other("device opened twice"))
    }
}

fn host(device: FakeDevice) -> Result<Host<FakeDevice>, Error> {
    Host::with_backend(&FakeBackend {
        version: "2\n",
        device: Cell::new(Some(device)),
        opens: Cell::new(0),
    })
}

fn name(value: &str) -> Name {
    let mut name = [0; 64];
    name[..value.len()].copy_from_slice(value.as_bytes());
    name
}

#[test]
fn wrong_abi_never_opens_a_device() {
    let backend = FakeBackend {
        version: "1\n",
        device: Cell::new(Some(FakeDevice::default())),
        opens: Cell::new(0),
    };
    assert!(
        matches!(Host::with_backend(&backend), Err(Error::AbiVersion { found }) if found == "1")
    );
    assert_eq!(backend.opens.get(), 0);
}

#[test]
fn machine_lookup_rejects_prefix_matches() -> Result<(), Error> {
    let mut host = host(FakeDevice {
        regions: vec![Listed {
            memory: name("virtax-mch_1234"),
            ..Listed::default()
        }],
        ..FakeDevice::default()
    })?;
    assert!(matches!(
        host.find_region("mch_123"),
        Err(Error::RegionNotFound(_))
    ));
    Ok(())
}

#[test]
fn machine_lookup_reads_every_region_batch() -> Result<(), Error> {
    let mut regions = vec![Listed::default(); 1026];
    regions[0].memory = name("virtax-mch_1234");
    regions[1025].memory = name("virtax-mch_123");
    regions[1025].region = name("region-1026");
    let mut host = host(FakeDevice {
        regions,
        ..FakeDevice::default()
    })?;
    assert_eq!(host.find_region("mch_123")?.region, name("region-1026"));
    assert_eq!(host.device.region_offsets, [0, 512, 1024]);
    assert_eq!(host.held()?.regions, 1026);
    Ok(())
}

#[test]
fn machine_lookup_checks_the_pci_hole_limit() -> Result<(), Error> {
    let mut host = host(FakeDevice {
        regions: vec![Listed {
            memory: name("virtax-mch_123"),
            size: MAX_MACHINE_SIZE + 1,
            ..Listed::default()
        }],
        ..FakeDevice::default()
    })?;
    assert!(matches!(
        host.find_region("mch_123"),
        Err(Error::MachineTooLarge(_))
    ));
    Ok(())
}

#[test]
fn holds_retries_with_the_exact_returned_count() -> Result<(), Error> {
    let mut host = host(FakeDevice {
        growth: 2,
        ..FakeDevice::default()
    })?;
    let runs = host.holds(&name("layer"))?;
    assert_eq!(host.device.capacities, [512, 529, 546]);
    assert_eq!(
        runs,
        [Pages {
            from: 4096,
            size: 8192
        }]
    );
    Ok(())
}

#[test]
fn holds_stops_retrying_a_continuously_growing_layer() -> Result<(), Error> {
    let mut host = host(FakeDevice {
        growth: usize::MAX,
        ..FakeDevice::default()
    })?;
    assert!(matches!(
        host.holds(&name("layer")),
        Err(Error::HoldsRetries)
    ));
    assert_eq!(host.device.capacities.len(), HOLD_ATTEMPTS);
    Ok(())
}

#[test]
fn read_fills_absolute_zero_runs_in_each_chunk() -> Result<(), Error> {
    let mut host = host(FakeDevice::default())?;
    let mut buffer = vec![0xa5; READ_BATCH + 2 * PAGE];
    let start = 3 * PAGE as u64;
    host.read(&name("region"), start, &mut buffer)?;
    assert_eq!(
        host.device.read_calls,
        [(start, READ_BATCH), (start + READ_BATCH as u64, 2 * PAGE)]
    );
    for chunk in buffer.chunks(READ_BATCH) {
        assert!(chunk[..PAGE].iter().all(|&byte| byte == 0));
        assert!(chunk[PAGE..].iter().all(|&byte| byte == 0x42));
    }
    Ok(())
}

#[test]
fn read_reports_a_region_disappearing_between_chunks() -> Result<(), Error> {
    let mut host = host(FakeDevice {
        vanish_on_second_read: true,
        ..FakeDevice::default()
    })?;
    let mut buffer = vec![0; 2 * READ_BATCH + PAGE];
    let error = host.read(&name("region"), 0, &mut buffer);
    assert!(matches!(
        error,
        Err(Error::KernelFailure {
            call: "read",
            code: 2
        })
    ));
    assert_eq!(host.device.read_calls.len(), 2);
    Ok(())
}

#[test]
fn read_rejects_zero_runs_outside_the_chunk() {
    let mut buffer = [0x5a; PAGE];
    let run = Pages {
        from: 0,
        size: PAGE as u64,
    };
    assert!(zero_runs(&mut buffer, PAGE as u64, &[run]).is_err());
    assert_eq!(buffer, [0x5a; PAGE]);
}

#[test]
fn e9_host_declares_and_ships_the_abi_license() {
    assert!(include_str!("../Cargo.toml").contains("license = \"Apache-2.0 AND MIT\""));
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("LICENSE-MIT");
    let mit = std::fs::read_to_string(path).unwrap();
    assert!(mit.contains("2026 Azin Tech Operating Company B.V."));
    assert!(mit.contains("Permission is hereby granted"));
    assert!(mit.contains("USE OR OTHER DEALINGS IN THE SOFTWARE."));
}
