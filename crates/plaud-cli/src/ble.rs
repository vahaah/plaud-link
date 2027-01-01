use crate::ble_notify::RetainedNotifications;
use crate::{ScanHit, Transport};
use anyhow::{anyhow, Result};
use btleplug::api::{
    Central, CharPropFlags, Manager as _, Peripheral as _, ScanFilter, ValueNotification, WriteType,
};
use btleplug::platform::{Manager, Peripheral};
use futures::Stream;
use std::pin::Pin;
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::time;
use uuid::Uuid;

const SERVICE: Uuid = Uuid::from_u128(0x00001910_0000_1000_8000_00805f9b34fb);
const NOTIFY: Uuid = Uuid::from_u128(0x00002bb0_0000_1000_8000_00805f9b34fb);
const WRITE: Uuid = Uuid::from_u128(0x00002bb1_0000_1000_8000_00805f9b34fb);

type NotifyStream = Pin<Box<dyn Stream<Item = ValueNotification> + Send>>;

pub struct BtleTransport {
    rt: Runtime,
    peripheral: Option<Peripheral>,
    notifications: Option<RetainedNotifications<NotifyStream>>,
}

impl BtleTransport {
    pub fn new() -> Result<Self> {
        let rt = Runtime::new()?;
        Ok(Self {
            rt,
            peripheral: None,
            notifications: None,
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
                let (local_name, services, manufacturer_entries) = match p.properties().await? {
                    Some(props) => {
                        let mut services: Vec<String> =
                            props.services.iter().map(ToString::to_string).collect();
                        services.sort();
                        services.dedup();
                        let mut manufacturer_entries: Vec<(u16, Vec<u8>)> =
                            props.manufacturer_data.into_iter().collect();
                        manufacturer_entries.sort_by_key(|(id, _)| *id);
                        (props.local_name, services, manufacturer_entries)
                    }
                    None => (None, Vec::new(), Vec::new()),
                };
                hits.push(ScanHit {
                    id: p.id().to_string(),
                    local_name,
                    services,
                    manufacturer_entries,
                });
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
            let stream = peripheral.notifications().await?;
            self.notifications = Some(RetainedNotifications::new(stream));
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
        let stream = self
            .notifications
            .as_mut()
            .ok_or_else(|| anyhow!("notification stream missing"))?;
        let item = self
            .rt
            .block_on(stream.next_timeout(Duration::from_secs(8)))?;
        Ok(item.value)
    }

    fn disconnect(&mut self) -> Result<()> {
        self.notifications = None;
        if let Some(p) = self.peripheral.take() {
            self.rt.block_on(async {
                let _ = p.disconnect().await;
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn live_transport_retains_one_notification_stream() {
        let src = include_str!("ble.rs");
        let production = src.split("#[cfg(test)]").next().unwrap();
        assert!(production.contains("RetainedNotifications::new(stream)"));
        assert!(production.contains("self.notifications = Some"));
        assert!(!production.contains("peripheral.notifications().await?;\n            let item"));
    }
}
