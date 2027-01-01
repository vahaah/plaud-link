use crate::{ScanHit, Transport};
use anyhow::{anyhow, Result};
use btleplug::api::{Central, CharPropFlags, Manager as _, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::{Manager, Peripheral};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::time;
use uuid::Uuid;

const SERVICE: Uuid = Uuid::from_u128(0x00001910_0000_1000_8000_00805f9b34fb);
const NOTIFY: Uuid = Uuid::from_u128(0x00002bb0_0000_1000_8000_00805f9b34fb);
const WRITE: Uuid = Uuid::from_u128(0x00002bb1_0000_1000_8000_00805f9b34fb);

pub struct BtleTransport {
    rt: Runtime,
    peripheral: Option<Peripheral>,
    notifications: Vec<Vec<u8>>,
}

impl BtleTransport {
    pub fn new() -> Result<Self> {
        let rt = Runtime::new()?;
        Ok(Self {
            rt,
            peripheral: None,
            notifications: Vec::new(),
        })
    }
}

impl Transport for BtleTransport {
    fn scan(&mut self) -> Result<Vec<ScanHit>> {
        self.rt.block_on(async {
            let manager = Manager::new().await?;
            let adapters = manager.adapters().await?;
            let central = adapters
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("no Bluetooth adapter"))?;
            central.start_scan(ScanFilter::default()).await?;
            time::sleep(Duration::from_secs(4)).await;
            let mut hits = Vec::new();
            for p in central.peripherals().await? {
                if let Some(props) = p.properties().await? {
                    for (id, data) in props.manufacturer_data {
                        hits.push(ScanHit {
                            id: p.id().to_string(),
                            manufacturer_id: id,
                            manufacturer_data: data,
                        });
                    }
                }
            }
            let _ = central.stop_scan().await;
            Ok(hits)
        })
    }

    fn connect(&mut self, id: &str) -> Result<()> {
        self.rt.block_on(async {
            let manager = Manager::new().await?;
            let adapters = manager.adapters().await?;
            let central = adapters
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("no Bluetooth adapter"))?;
            central.start_scan(ScanFilter::default()).await?;
            time::sleep(Duration::from_secs(3)).await;
            let peripherals = central.peripherals().await?;
            let peripheral = peripherals
                .into_iter()
                .find(|p| p.id().to_string() == id)
                .ok_or_else(|| anyhow!("device not found"))?;
            peripheral.connect().await?;
            peripheral.discover_services().await?;
            let chars = peripheral.characteristics();
            let notify = chars
                .iter()
                .find(|c| c.uuid == NOTIFY && c.service_uuid == SERVICE)
                .ok_or_else(|| anyhow!("notify characteristic missing"))?;
            if notify.properties.contains(CharPropFlags::NOTIFY) {
                peripheral.subscribe(notify).await?;
            }
            self.peripheral = Some(peripheral);
            Ok(())
        })
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let peripheral = self
            .peripheral
            .as_ref()
            .ok_or_else(|| anyhow!("not connected"))?
            .clone();
        self.rt.block_on(async {
            let chars = peripheral.characteristics();
            let write = chars
                .iter()
                .find(|c| c.uuid == WRITE && c.service_uuid == SERVICE)
                .ok_or_else(|| anyhow!("write characteristic missing"))?;
            peripheral
                .write(write, bytes, WriteType::WithoutResponse)
                .await?;
            Ok(())
        })
    }

    fn notify(&mut self) -> Result<Vec<u8>> {
        if let Some(n) = self.notifications.pop() {
            return Ok(n);
        }
        let peripheral = self
            .peripheral
            .as_ref()
            .ok_or_else(|| anyhow!("not connected"))?
            .clone();
        self.rt.block_on(async {
            let mut stream = peripheral.notifications().await?;
            let item = time::timeout(
                Duration::from_secs(8),
                futures::StreamExt::next(&mut stream),
            )
            .await
            .map_err(|_| anyhow!("notify timeout"))?
            .ok_or_else(|| anyhow!("notify stream ended"))?;
            Ok(item.value)
        })
    }

    fn disconnect(&mut self) -> Result<()> {
        if let Some(p) = self.peripheral.take() {
            self.rt.block_on(async {
                let _ = p.disconnect().await;
            });
        }
        Ok(())
    }
}
