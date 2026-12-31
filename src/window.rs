use std::{
    ops::Range,
    time::{Duration, Instant},
};

use crate::{client::RequestResult, histogram::Histogram};

/// Smallest or largest latency in the window and how many requests share it.
type Extreme = Option<(Duration, usize)>;

/// Stats for the requests that ended within the last `length` seconds.
/// They are updated with the requests that entered or left the window. All the requests in it are
/// read again only when the timescale, the histogram bins or the fastest or slowest latency change.
#[derive(Default)]
pub struct Window {
    length: f64,
    /// Requests in the window, as indexes into the results
    range: Range<usize>,
    fastest: Extreme,
    slowest: Extreme,
    total_latency: Duration,
    total_first_byte: Duration,
    num_first_byte: usize,
    total_bytes: u64,
    histogram: Option<Histogram>,
}

impl Window {
    /// Move the window to `now`. `results` must be the same append-only list on every call.
    pub fn update(&mut self, results: &[RequestResult], now: Instant, length: f64) {
        if self.length != length {
            *self = Self {
                length,
                ..Default::default()
            };
        }

        let start = self.range.start
            + results[self.range.start..]
                .partition_point(|r| (now - r.end).as_secs_f64() > self.length);
        if start >= self.range.end {
            // Nothing is left from the previous window
            *self = Self {
                length,
                range: start..start,
                ..Default::default()
            };
        }

        for r in &results[self.range.start..start] {
            self.remove(r);
        }
        for r in &results[self.range.end..] {
            self.add(r);
        }
        self.range = start..results.len();

        let is_gone = |extreme: Extreme| extreme.is_some_and(|(_, count)| count == 0);
        if is_gone(self.fastest) || is_gone(self.slowest) {
            self.fastest = None;
            self.slowest = None;
            for r in &results[self.range.clone()] {
                self.add_extremes(r.duration());
            }
        }
    }

    fn add(&mut self, r: &RequestResult) {
        let latency = r.duration();
        self.add_extremes(latency);
        self.total_latency += latency;
        if let Some(first_byte) = r.first_byte {
            self.total_first_byte += first_byte - r.start;
            self.num_first_byte += 1;
        }
        self.total_bytes += r.len_bytes as u64;
        if let Some(histogram) = &mut self.histogram {
            histogram.add(latency.as_secs_f64());
        }
    }

    fn remove(&mut self, r: &RequestResult) {
        let latency = r.duration();
        for (value, count) in [&mut self.fastest, &mut self.slowest].into_iter().flatten() {
            if *value == latency {
                *count -= 1;
            }
        }
        self.total_latency -= latency;
        if let Some(first_byte) = r.first_byte {
            self.total_first_byte -= first_byte - r.start;
            self.num_first_byte -= 1;
        }
        self.total_bytes -= r.len_bytes as u64;
        if let Some(histogram) = &mut self.histogram {
            histogram.remove(latency.as_secs_f64());
        }
    }

    fn add_extremes(&mut self, latency: Duration) {
        match &mut self.fastest {
            Some((value, count)) if *value == latency => *count += 1,
            Some((value, _)) if *value < latency => {}
            fastest => *fastest = Some((latency, 1)),
        }
        match &mut self.slowest {
            Some((value, count)) if *value == latency => *count += 1,
            Some((value, _)) if *value > latency => {}
            slowest => *slowest = Some((latency, 1)),
        }
    }

    pub fn len(&self) -> usize {
        self.range.len()
    }

    pub fn fastest(&self) -> f64 {
        self.fastest.map_or(f64::INFINITY, |(v, _)| v.as_secs_f64())
    }

    pub fn slowest(&self) -> f64 {
        self.slowest
            .map_or(f64::NEG_INFINITY, |(v, _)| v.as_secs_f64())
    }

    pub fn average(&self) -> f64 {
        self.total_latency.as_secs_f64() / self.len() as f64
    }

    pub fn average_first_byte(&self) -> f64 {
        self.total_first_byte.as_secs_f64() / self.num_first_byte as f64
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Latency histogram
    pub fn histogram(&mut self, results: &[RequestResult], bins: usize) -> Vec<(f64, usize)> {
        let (min, max) = (self.fastest(), self.slowest());
        if let Some(histogram) = &self.histogram
            && histogram.has_bins(min, max, bins)
        {
            return histogram.to_vec();
        }

        let mut histogram = Histogram::new(min, max, bins);
        for r in &results[self.range.clone()] {
            histogram.add(r.duration().as_secs_f64());
        }
        let values = histogram.to_vec();
        self.histogram = Some(histogram);
        values
    }
}

#[cfg(test)]
mod tests {
    use float_cmp::assert_approx_eq;
    use hyper::StatusCode;
    use rand::{RngExt, SeedableRng};

    use super::*;
    use crate::{histogram::histogram, pcg64si::Pcg64Si};

    fn result(
        end: Instant,
        latency: Duration,
        first_byte: bool,
        len_bytes: usize,
    ) -> RequestResult {
        let start = end - latency;
        RequestResult {
            rng: SeedableRng::seed_from_u64(0),
            start_latency_correction: None,
            start,
            connection_time: None,
            first_byte: first_byte.then(|| start + latency / 2),
            end,
            status: StatusCode::OK,
            len_bytes,
        }
    }

    fn assert_same(actual: f64, expected: f64) {
        assert!(
            actual == expected || actual.is_nan() && expected.is_nan(),
            "{actual} != {expected}"
        );
    }

    /// Compare every number with the one calculated from all the requests in the window.
    fn check(window: &mut Window, results: &[RequestResult], now: Instant, length: f64) {
        window.update(results, now, length);

        let expected: Vec<&RequestResult> = results
            .iter()
            .filter(|r| (now - r.end).as_secs_f64() <= length)
            .collect();
        let latencies: Vec<f64> = expected
            .iter()
            .map(|r| r.duration().as_secs_f64())
            .collect();
        let first_bytes: Vec<f64> = expected
            .iter()
            .filter_map(|r| r.first_byte.map(|fb| (fb - r.start).as_secs_f64()))
            .collect();
        let bytes: usize = expected.iter().map(|r| r.len_bytes).sum();

        assert_eq!(window.len(), expected.len());
        assert_same(
            window.fastest(),
            latencies.iter().copied().fold(f64::INFINITY, f64::min),
        );
        assert_same(
            window.slowest(),
            latencies.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        );
        for (actual, values) in [
            (window.average(), &latencies),
            (window.average_first_byte(), &first_bytes),
        ] {
            if values.is_empty() {
                assert!(actual.is_nan());
            } else {
                let expected = values.iter().sum::<f64>() / values.len() as f64;
                assert_approx_eq!(f64, actual, expected, epsilon = 1e-9);
            }
        }
        assert_eq!(window.total_bytes(), bytes as u64);
        for bins in [2, 11] {
            let actual = window.histogram(results, bins);
            let expected = histogram(&latencies, bins);
            assert_eq!(actual.len(), expected.len());
            for (actual, expected) in actual.into_iter().zip(expected) {
                assert_same(actual.0, expected.0);
                assert_eq!(actual.1, expected.1);
            }
        }
    }

    #[test]
    fn test_window_matches_recalculated_stats() {
        for seed in 0..50 {
            let mut rng = Pcg64Si::seed_from_u64(seed);
            let begin = Instant::now() + Duration::from_secs(10);
            let mut now = begin;
            let mut results = Vec::new();
            let mut window = Window::default();
            let mut length = 1.0;
            // A few distinct latencies make requests share the fastest and slowest one
            let distinct = [1, 3, 1000][seed as usize % 3];

            for _ in 0..200 {
                for _ in 0..rng.random_range(0..20) {
                    now += Duration::from_micros(rng.random_range(0..5000));
                    let latency = Duration::from_micros(100 + 7 * rng.random_range(0..distinct));
                    results.push(result(
                        now,
                        latency,
                        rng.random_bool(0.8),
                        rng.random_range(0..100),
                    ));
                }
                match rng.random_range(0..20) {
                    // The user changed the timescale
                    0 => length = [0.001, 0.1, 1.0, 10.0][rng.random_range(0..4)],
                    // Nothing finished for a while
                    1 => now += Duration::from_millis(rng.random_range(0..1500)),
                    _ => {}
                }
                check(&mut window, &results, now, length);
            }
        }
    }

    #[test]
    fn test_window_forgets_slowest_request() {
        let begin = Instant::now() + Duration::from_secs(10);
        let at = |ms| begin + Duration::from_millis(ms);
        let ms = Duration::from_millis;
        let results = [
            result(at(0), ms(500), true, 1),
            result(at(600), ms(20), true, 1),
            result(at(700), ms(10), true, 1),
        ];
        let mut window = Window::default();

        check(&mut window, &results, at(700), 1.0);
        assert_eq!(window.slowest(), 0.5);
        check(&mut window, &results, at(1500), 1.0);
        assert_eq!(window.slowest(), 0.02);
        check(&mut window, &results, at(5000), 1.0);
        assert_eq!(window.len(), 0);
    }
}
