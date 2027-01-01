use crate::ble_notify::RetainedNotifications;
use crate::{ScanHit, Transport};
use anyhow::{anyhow, Result};
use btleplug::api::{
    Central, CharPropFlags, Manager as _, Peripheral as _, ScanFilter, ValueNotification, WriteType,
};
use btleplug::platform::{Adapter, Manager, Peripheral};
use futures::Stream;
use std::pin::Pin;
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::time;
use uuid::Uuid;

const SERVICE: Uuid = Uuid::from_u128(0x00001910_0000_1000_8000_00805f9b34fb);
const NOTIFY: Uuid = Uuid::from_u128(0x00002bb0_0000_1000_8000_00805f9b34fb);
const WRITE: Uuid = Uuid::from_u128(0x00002bb1_0000_1000_8000_00805f9b34fb);
const POST_SUBSCRIBE_SETTLE: Duration = Duration::from_millis(350);
const WRITE_PACE: Duration = Duration::from_millis(60);
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(12);
const DEBUG_WRITE_PREFIX_LEN: usize = 2;
const DEBUG_NOTIFY_PREFIX_LEN: usize = 4;

type NotifyStream = Pin<Box<dyn Stream<Item = ValueNotification> + Send>>;

pub struct BtleTransport {
    rt: Runtime,
    peripheral: Option<Peripheral>,
    notifications: Option<RetainedNotifications<NotifyStream>>,
    debug: bool,
}

impl BtleTransport {
    pub fn new() -> Result<Self> {
        Self::with_debug(false)
    }

    pub fn with_debug(debug: bool) -> Result<Self> {
        let rt = Runtime::new()?;
        Ok(Self {
            rt,
            peripheral: None,
            notifications: None,
            debug,
        })
    }
}

/// Prefer confirmed writes when the characteristic supports them so CoreBluetooth
/// can fragment payloads that exceed the current ATT MTU.
pub(crate) fn select_write_type(properties: CharPropFlags) -> Result<WriteType> {
    if properties.contains(CharPropFlags::WRITE) {
        Ok(WriteType::WithResponse)
    } else if properties.contains(CharPropFlags::WRITE_WITHOUT_RESPONSE) {
        Ok(WriteType::WithoutResponse)
    } else {
        Err(anyhow!("write characteristic does not support writes"))
    }
}

fn debug_prefix(bytes: &[u8], max_len: usize) -> &[u8] {
    &bytes[..bytes.len().min(max_len)]
}

pub(crate) fn debug_write_prefix(bytes: &[u8]) -> &[u8] {
    debug_prefix(bytes, DEBUG_WRITE_PREFIX_LEN)
}

pub(crate) fn debug_notify_prefix(bytes: &[u8]) -> &[u8] {
    debug_prefix(bytes, DEBUG_NOTIFY_PREFIX_LEN)
}

pub(crate) fn format_debug_write(write_type: WriteType, bytes: &[u8]) -> String {
    format!(
        "ble: write type={:?} len={} prefix={:02x?}",
        write_type,
        bytes.len(),
        debug_write_prefix(bytes)
    )
}

pub(crate) fn format_debug_notify(bytes: &[u8]) -> String {
    format!(
        "ble: notify len={} prefix={:02x?}",
        bytes.len(),
        debug_notify_prefix(bytes)
    )
}

fn format_debug_connect(write_props: CharPropFlags, notify_props: CharPropFlags) -> String {
    format!("ble: connect ok; write_props={write_props:?} notify_props={notify_props:?}")
}

async fn lookup_peripheral(central: &Adapter, id: &str) -> Result<Option<Peripheral>> {
    Ok(central
        .peripherals()
        .await?
        .into_iter()
        .find(|p| p.id().to_string() == id))
}

async fn find_peripheral(central: &Adapter, id: &str) -> Result<Peripheral> {
    if let Some(peripheral) = lookup_peripheral(central, id).await? {
        return Ok(peripheral);
    }
    match central.start_scan(ScanFilter::default()).await {
        Ok(()) => {
            time::sleep(Duration::from_secs(3)).await;
            lookup_peripheral(central, id)
                .await?
                .ok_or_else(|| anyhow!("device not found"))
        }
        Err(err) => {
            if let Some(peripheral) = lookup_peripheral(central, id).await? {
                Ok(peripheral)
            } else {
                Err(err.into())
            }
        }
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
                let (local_name, services, manufacturer_entries, rssi) =
                    match p.properties().await? {
                        Some(props) => {
                            let mut services: Vec<String> =
                                props.services.iter().map(ToString::to_string).collect();
                            services.sort();
                            services.dedup();
                            let mut manufacturer_entries: Vec<(u16, Vec<u8>)> =
                                props.manufacturer_data.into_iter().collect();
                            manufacturer_entries.sort_by_key(|(id, _)| *id);
                            (props.local_name, services, manufacturer_entries, props.rssi)
                        }
                        None => (None, Vec::new(), Vec::new(), None),
                    };
                hits.push(ScanHit {
                    id: p.id().to_string(),
                    local_name,
                    services,
                    manufacturer_entries,
                    rssi,
                });
            }
            let _ = central.stop_scan().await;
            Ok(hits)
        })
    }

    fn connect(&mut self, id: &str) -> Result<()> {
        let debug = self.debug;
        self.rt.block_on(async {
            let manager = Manager::new().await?;
            let adapters = manager.adapters().await?;
            let central = adapters
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("no Bluetooth adapter"))?;
            let peripheral = find_peripheral(&central, id).await?;
            if !peripheral.is_connected().await.unwrap_or(false) {
                peripheral.connect().await?;
            }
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
            // CoreBluetooth may still be enabling CCCD notifications and negotiating MTU.
            time::sleep(POST_SUBSCRIBE_SETTLE).await;
            if debug {
                let write_props = chars
                    .iter()
                    .find(|c| c.uuid == WRITE && c.service_uuid == SERVICE)
                    .map(|c| c.properties)
                    .unwrap_or_else(CharPropFlags::empty);
                eprintln!("{}", format_debug_connect(write_props, notify.properties));
            }
            self.peripheral = Some(peripheral);
            Ok(())
        })
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let debug = self.debug;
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
            let write_type = select_write_type(write.properties)?;
            if debug {
                eprintln!("{}", format_debug_write(write_type, bytes));
            }
            peripheral.write(write, bytes, write_type).await?;
            time::sleep(WRITE_PACE).await;
            Ok(())
        })
    }

    fn notify(&mut self) -> Result<Vec<u8>> {
        let debug = self.debug;
        let stream = self
            .notifications
            .as_mut()
            .ok_or_else(|| anyhow!("notification stream missing"))?;
        let item = self.rt.block_on(stream.next_timeout(NOTIFY_TIMEOUT))?;
        if debug {
            eprintln!("{}", format_debug_notify(&item.value));
        }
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
    use super::*;

    #[test]
    fn live_transport_retains_one_notification_stream() {
        let src = include_str!("ble.rs");
        let production = src.split("#[cfg(test)]").next().unwrap();
        assert!(production.contains("RetainedNotifications::new(stream)"));
        assert!(production.contains("self.notifications = Some"));
        assert!(!production.contains("peripheral.notifications().await?;\n            let item"));
    }

    #[test]
    fn write_type_prefers_with_response_when_write_is_supported() {
        assert_eq!(
            select_write_type(CharPropFlags::WRITE).unwrap(),
            WriteType::WithResponse
        );
        assert_eq!(
            select_write_type(CharPropFlags::WRITE | CharPropFlags::WRITE_WITHOUT_RESPONSE)
                .unwrap(),
            WriteType::WithResponse
        );
    }

    #[test]
    fn write_type_falls_back_to_without_response() {
        assert_eq!(
            select_write_type(CharPropFlags::WRITE_WITHOUT_RESPONSE).unwrap(),
            WriteType::WithoutResponse
        );
    }

    #[test]
    fn debug_write_format_prints_at_most_two_prefix_bytes() {
        let packet = [0x10, 0xFE, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5];
        assert_eq!(debug_write_prefix(&packet), &[0x10, 0xFE]);
        assert!(debug_write_prefix(&packet).len() <= 2);
        let line = format_debug_write(WriteType::WithResponse, &packet);
        assert_eq!(line, "ble: write type=WithResponse len=7 prefix=[10, fe]");
        for secret in ["a1", "b2", "c3", "d4", "e5"] {
            assert!(
                !line.contains(secret),
                "write debug leaked payload byte {secret}: {line}"
            );
        }
    }

    #[test]
    fn debug_notify_format_prints_at_most_four_prefix_bytes() {
        let packet = [0x11, 0xFE, 0x01, 0x00, 0xA1, 0xB2, 0xC3, 0xD4];
        assert_eq!(debug_notify_prefix(&packet), &[0x11, 0xFE, 0x01, 0x00]);
        assert!(debug_notify_prefix(&packet).len() <= 4);
        let line = format_debug_notify(&packet);
        assert_eq!(line, "ble: notify len=8 prefix=[11, fe, 01, 00]");
        for secret in ["a1", "b2", "c3", "d4"] {
            assert!(
                !line.contains(secret),
                "notify debug leaked payload byte {secret}: {line}"
            );
        }
    }
}
