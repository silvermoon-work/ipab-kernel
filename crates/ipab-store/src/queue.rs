use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};

use ipab_protocol::v2::ROOT_BUSY;

use crate::RootOpError;

const MAX_WAITING: usize = 64;

#[derive(Default)]
pub(super) struct RootQueues {
    lanes: Mutex<HashMap<String, VecDeque<Arc<Signal>>>>,
}

#[derive(Default)]
struct Signal {
    granted: Mutex<bool>,
    ready: Condvar,
}

pub(super) struct Ticket<'a> {
    queues: &'a RootQueues,
    root_id: &'a str,
    signal: Arc<Signal>,
}

impl RootQueues {
    // The front includes the active ticket, even before its owner wakes up.
    pub(super) fn enqueue<'a>(&'a self, root_id: &'a str) -> Result<Ticket<'a>, RootOpError> {
        let mut lanes = self.lanes.lock().unwrap_or_else(|e| e.into_inner());
        let lane = lanes.entry(root_id.to_owned()).or_default();
        if lane.len() > MAX_WAITING {
            return Err(RootOpError::Root(ROOT_BUSY));
        }
        let signal = Arc::new(Signal {
            granted: Mutex::new(lane.is_empty()),
            ready: Condvar::new(),
        });
        lane.push_back(signal.clone());
        Ok(Ticket {
            queues: self,
            root_id,
            signal,
        })
    }
}

impl Ticket<'_> {
    pub(super) fn wait(&self) {
        let granted = self
            .signal
            .granted
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        drop(
            self.signal
                .ready
                .wait_while(granted, |granted| !*granted)
                .unwrap_or_else(|e| e.into_inner()),
        );
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        let mut lanes = self.queues.lanes.lock().unwrap_or_else(|e| e.into_inner());
        let lane = lanes.get_mut(self.root_id).expect("live ticket has a lane");
        let index = lane
            .iter()
            .position(|signal| Arc::ptr_eq(signal, &self.signal))
            .expect("live ticket is in its lane");
        lane.remove(index);
        if lane.is_empty() {
            lanes.remove(self.root_id);
        } else if index == 0 {
            let next = &lane[0];
            *next.granted.lock().unwrap_or_else(|e| e.into_inner()) = true;
            next.ready.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sixty_four_waiters_fifo_cancellation_and_idle_cleanup() {
        let queues = RootQueues::default();
        let active = queues.enqueue("a").unwrap();
        active.wait();
        let mut waiting: VecDeque<_> = (0..64).map(|_| queues.enqueue("a").unwrap()).collect();
        let err = queues.enqueue("a").err().unwrap();
        assert_eq!(
            (err.http_status(), err.code(), err.detail()),
            (429, "root.busy", None)
        );
        let other = queues.enqueue("b").unwrap();
        other.wait();
        drop(other);
        drop(waiting.remove(32));
        waiting.push_back(queues.enqueue("a").unwrap());
        drop(active);
        while let Some(next) = waiting.pop_front() {
            assert!(*next.signal.granted.lock().unwrap());
            assert!(waiting
                .iter()
                .all(|ticket| !*ticket.signal.granted.lock().unwrap()));
        }
        assert!(queues.lanes.lock().unwrap().is_empty());
        queues.enqueue("a").unwrap().wait();
    }
}
