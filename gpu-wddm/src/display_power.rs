// A power callback can arrive without a present or an active VSync subscription.
// Publish only intent here. The flip timer owns all scanout submissions.
use core::sync::atomic::{AtomicU32, Ordering};

#[derive(Default)]
pub struct PanelPower(AtomicU32);
impl PanelPower {
    const ADAPTER: u32 = 1;
    const MONITOR: u32 = 2;
    const HIDDEN: u32 = 4;
    const PATH_OFF: u32 = 8;

    fn set(&self, reason: u32, off: bool) {
        if off {
            self.0.fetch_or(reason, Ordering::AcqRel);
        } else {
            self.0.fetch_and(!reason, Ordering::AcqRel);
        }
    }

    pub fn device(&self, uid: u32, state: i32) {
        let reason = match uid {
            u32::MAX => Self::ADAPTER,
            0 => Self::MONITOR,
            _ => return,
        };
        match state {
            1 => self.set(reason, false), // D0
            2..=4 => self.set(reason, true), // D1..D3
            _ => (),
        }
    }

    pub fn visible(&self, source: u32, visible: bool) {
        if source == 0 || source == u32::MAX {
            self.set(Self::HIDDEN, !visible);
        }
    }

    pub fn path(&self, powered_off: bool) {
        self.set(Self::PATH_OFF, powered_off);
    }

    pub fn blank(&self) -> bool {
        self.0.load(Ordering::Acquire) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_reasons() {
        let p = PanelPower::default();
        assert!(!p.blank());
        p.device(0, 4); p.device(u32::MAX, 4); p.visible(0, false); p.path(true);
        p.visible(u32::MAX, true); p.device(0, 1);
        assert!(p.blank());
        p.path(false); assert!(p.blank());
        p.device(u32::MAX, 1); assert!(!p.blank());
    }
    #[test]
    fn ignore_unrelated_ids_and_unspecified_states() {
        let p = PanelPower::default();
        p.device(1, 4); p.device(0, 0); p.visible(1, false);
        assert!(!p.blank());
    }
    #[test]
    fn repeated_sleep_wake() {
        let p = PanelPower::default();
        for _ in 0..1000 {
            for d in 2..=4 {
                p.device(0, d); p.device(0, d); assert!(p.blank());
                p.device(0, 1); assert!(!p.blank());
            }
            p.visible(0, false); assert!(p.blank());
            p.visible(0, true); assert!(!p.blank());
            p.path(true); assert!(p.blank()); p.path(false); assert!(!p.blank());
        }
    }
}
