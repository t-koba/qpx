use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum DatagramLane {
    Client(SocketAddr),
    OriginalTarget {
        client: SocketAddr,
        target: SocketAddr,
    },
}

impl DatagramLane {
    fn for_packet(client: SocketAddr, target: Option<SocketAddr>) -> Self {
        match target {
            Some(target) => Self::OriginalTarget { client, target },
            None => Self::Client(client),
        }
    }
}

pub(super) struct PendingDatagram {
    pub(super) client_addr: SocketAddr,
    pub(super) original_target: Option<SocketAddr>,
    pub(super) packet: Vec<u8>,
    pub(super) received_at: Instant,
}

pub(super) struct DatagramScheduler {
    max_active_lanes: usize,
    max_pending_datagrams: usize,
    max_pending_per_lane: usize,
    pending_by_lane: HashMap<DatagramLane, VecDeque<PendingDatagram>>,
    ready_lanes: VecDeque<DatagramLane>,
    ready_set: HashSet<DatagramLane>,
    active_lanes: HashSet<DatagramLane>,
    pending_count: usize,
}

impl DatagramScheduler {
    pub(super) fn new(
        max_active_lanes: usize,
        max_pending_datagrams: usize,
        max_pending_per_lane: usize,
    ) -> Self {
        Self {
            max_active_lanes,
            max_pending_datagrams,
            max_pending_per_lane,
            pending_by_lane: HashMap::new(),
            ready_lanes: VecDeque::new(),
            ready_set: HashSet::new(),
            active_lanes: HashSet::new(),
            pending_count: 0,
        }
    }

    pub(super) fn enqueue(
        &mut self,
        client_addr: SocketAddr,
        original_target: Option<SocketAddr>,
        packet: &[u8],
        received_at: Instant,
    ) -> bool {
        let lane = DatagramLane::for_packet(client_addr, original_target);
        if self.pending_count >= self.max_pending_datagrams
            || self
                .pending_by_lane
                .get(&lane)
                .is_some_and(|queue| queue.len() >= self.max_pending_per_lane)
        {
            return false;
        }

        self.pending_by_lane
            .entry(lane)
            .or_default()
            .push_back(PendingDatagram {
                client_addr,
                original_target,
                packet: packet.to_vec(),
                received_at,
            });
        self.pending_count += 1;
        if !self.active_lanes.contains(&lane) && self.ready_set.insert(lane) {
            self.ready_lanes.push_back(lane);
        }
        true
    }

    pub(super) fn take_ready(&mut self) -> Option<(DatagramLane, PendingDatagram)> {
        if self.active_lanes.len() >= self.max_active_lanes {
            return None;
        }

        while let Some(lane) = self.ready_lanes.pop_front() {
            self.ready_set.remove(&lane);
            let datagram = self
                .pending_by_lane
                .get_mut(&lane)
                .and_then(VecDeque::pop_front);
            let queue_is_empty = self
                .pending_by_lane
                .get(&lane)
                .is_none_or(VecDeque::is_empty);
            if queue_is_empty {
                self.pending_by_lane.remove(&lane);
            }
            let Some(datagram) = datagram else {
                continue;
            };

            self.pending_count -= 1;
            self.active_lanes.insert(lane);
            return Some((lane, datagram));
        }
        None
    }

    pub(super) fn complete(&mut self, lane: DatagramLane) {
        let was_active = self.active_lanes.remove(&lane);
        debug_assert!(was_active, "completed an inactive UDP lane");
        if self
            .pending_by_lane
            .get(&lane)
            .is_some_and(|queue| !queue.is_empty())
            && self.ready_set.insert(lane)
        {
            self.ready_lanes.push_back(lane);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enqueue(
        scheduler: &mut DatagramScheduler,
        client: &str,
        target: Option<&str>,
        payload: &[u8],
    ) -> bool {
        scheduler.enqueue(
            client.parse().unwrap(),
            target.map(|target| target.parse().unwrap()),
            payload,
            Instant::now(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_lane_does_not_block_an_independent_flow() {
        use futures_util::{StreamExt, stream::FuturesUnordered};

        async fn process(
            lane: DatagramLane,
            datagram: PendingDatagram,
            delay_ms: u64,
        ) -> (DatagramLane, Vec<u8>) {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            (lane, datagram.packet)
        }

        let mut scheduler = DatagramScheduler::new(2, 4, 2);
        let mut in_flight = FuturesUnordered::new();
        let client_a = "127.0.0.1:10001";
        let client_b = "127.0.0.1:10002";
        let target = Some("192.0.2.10:443");
        let lane_a = DatagramLane::for_packet(
            client_a.parse().unwrap(),
            target.map(|s| s.parse().unwrap()),
        );
        let lane_b = DatagramLane::for_packet(
            client_b.parse().unwrap(),
            target.map(|s| s.parse().unwrap()),
        );

        assert!(enqueue(&mut scheduler, client_a, target, b"a1"));
        let (first_lane, first) = scheduler.take_ready().unwrap();
        assert_eq!(first_lane, lane_a);
        in_flight.push(process(first_lane, first, 50));

        assert!(enqueue(&mut scheduler, client_a, target, b"a2"));
        assert!(enqueue(&mut scheduler, client_b, target, b"b1"));
        let (second_lane, second) = scheduler.take_ready().unwrap();
        assert_eq!(second_lane, lane_b);
        in_flight.push(process(second_lane, second, 1));

        let (completed_lane, completed_packet) = in_flight.next().await.unwrap();
        assert_eq!(completed_lane, lane_b);
        assert_eq!(completed_packet, b"b1");
        scheduler.complete(completed_lane);
        assert!(scheduler.take_ready().is_none());

        let (completed_lane, completed_packet) = in_flight.next().await.unwrap();
        assert_eq!(completed_lane, lane_a);
        assert_eq!(completed_packet, b"a1");
        scheduler.complete(completed_lane);
        let (next_lane, next) = scheduler.take_ready().unwrap();
        assert_eq!(next_lane, lane_a);
        assert_eq!(next.packet, b"a2");
    }

    #[test]
    fn pending_admission_is_bounded_globally_and_per_lane() {
        let mut scheduler = DatagramScheduler::new(1, 2, 1);
        let client_a = "127.0.0.1:10001";
        let client_b = "127.0.0.1:10002";
        let client_c = "127.0.0.1:10003";
        let target = Some("192.0.2.10:443");

        assert!(enqueue(&mut scheduler, client_a, target, b"a1"));
        let (lane_a, _) = scheduler.take_ready().unwrap();
        assert!(enqueue(&mut scheduler, client_a, target, b"a2"));
        assert!(!enqueue(&mut scheduler, client_a, target, b"a3"));
        assert!(enqueue(&mut scheduler, client_b, target, b"b1"));
        assert!(!enqueue(&mut scheduler, client_c, target, b"c1"));
        assert!(scheduler.take_ready().is_none());

        scheduler.complete(lane_a);
        let (lane_b, b1) = scheduler.take_ready().unwrap();
        assert_eq!(
            lane_b,
            DatagramLane::for_packet(
                client_b.parse().unwrap(),
                target.map(|s| s.parse().unwrap())
            )
        );
        assert_eq!(b1.packet, b"b1");
        scheduler.complete(lane_b);
        let (next_lane, a2) = scheduler.take_ready().unwrap();
        assert_eq!(next_lane, lane_a);
        assert_eq!(a2.packet, b"a2");
    }
}
