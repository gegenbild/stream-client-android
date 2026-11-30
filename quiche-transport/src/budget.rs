//! Bound accepted sends until quiche consumes them or drops the connection.
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Used {
    count: usize,
    bytes: usize,
}

pub(super) struct Budget {
    max_count: usize,
    max_bytes: usize,
    used: Mutex<Used>,
}

impl Budget {
    pub fn new(max_count: usize, max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            max_count,
            max_bytes,
            used: Mutex::default(),
        })
    }

    pub fn reserve(self: &Arc<Self>, bytes: usize) -> Option<Reservation> {
        let mut used = self.used.lock().unwrap();
        if used.count == self.max_count || bytes > self.max_bytes - used.bytes {
            return None;
        }
        used.count += 1;
        used.bytes += bytes;
        Some(Reservation {
            budget: self.clone(),
            bytes,
        })
    }
}

pub(super) struct Reservation {
    budget: Arc<Budget>,
    bytes: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut used = self.budget.used.lock().unwrap();
        used.count -= 1;
        used.bytes -= self.bytes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_writes_hold_capacity_and_empty_fin_occupies_one_slot() {
        let pool = Budget::new(2, 65560);
        let data = pool.reserve(65560).unwrap();
        assert!(pool.reserve(1).is_none());
        let fin = pool.reserve(0).unwrap();
        assert!(pool.reserve(0).is_none());
        drop(data);
        assert!(pool.reserve(usize::MAX).is_none());
        let next = pool.reserve(65560).unwrap();
        drop(fin);
        assert!(pool.reserve(0).is_some());
        drop(next);
        assert!(pool.reserve(65560).is_some());
    }
}
