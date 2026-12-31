pub struct Histogram {
    min: f64,
    max: f64,
    bucket: Vec<usize>,
}

impl Histogram {
    pub fn new(min: f64, max: f64, bins: usize) -> Self {
        assert!(bins >= 2);
        Self {
            min,
            max,
            bucket: vec![0; bins],
        }
    }

    fn step(&self) -> f64 {
        (self.max - self.min) / (self.bucket.len() - 1) as f64
    }

    fn index(&self, v: f64) -> usize {
        std::cmp::min(
            ((v - self.min) / self.step()).ceil() as usize,
            self.bucket.len() - 1,
        )
    }

    pub fn add(&mut self, v: f64) {
        let i = self.index(v);
        self.bucket[i] += 1;
    }

    /// Remove a value that was added before
    pub fn remove(&mut self, v: f64) {
        let i = self.index(v);
        self.bucket[i] -= 1;
    }

    pub fn has_bins(&self, min: f64, max: f64, bins: usize) -> bool {
        self.min == min && self.max == max && self.bucket.len() == bins
    }

    pub fn to_vec(&self) -> Vec<(f64, usize)> {
        if self.min == self.max {
            return vec![(self.min, self.bucket.iter().sum())];
        }
        let step = self.step();
        self.bucket
            .iter()
            .enumerate()
            .map(|(i, v)| (self.min + step * i as f64, *v))
            .collect()
    }
}

pub fn histogram(values: &[f64], bins: usize) -> Vec<(f64, usize)> {
    let min = values.iter().collect::<average::Min>().min();
    let max = values.iter().collect::<average::Max>().max();
    let mut histogram = Histogram::new(min, max, bins);
    for &v in values {
        histogram.add(v);
    }
    histogram.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_histogram() {
        let values1: [f64; 10] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0];
        assert_eq!(
            histogram(&values1, 10),
            vec![
                (1.0, 1),
                (2.0, 1),
                (3.0, 1),
                (4.0, 1),
                (5.0, 1),
                (6.0, 1),
                (7.0, 1),
                (8.0, 1),
                (9.0, 1),
                (10.0, 1)
            ]
        );
        assert_eq!(
            histogram(&values1, 4),
            vec![(1.0, 1), (4.0, 3), (7.0, 3), (10.0, 3)]
        );
        assert_eq!(
            histogram(&values1, 17),
            vec![
                (1.0, 1),
                (1.5625, 0),
                (2.125, 1),
                (2.6875, 0),
                (3.25, 1),
                (3.8125, 0),
                (4.375, 1),
                (4.9375, 0),
                (5.5, 1),
                (6.0625, 1),
                (6.625, 0),
                (7.1875, 1),
                (7.75, 0),
                (8.3125, 1),
                (8.875, 0),
                (9.4375, 1),
                (10.0, 1)
            ]
        );

        let values2: [f64; 10] = [1.0, 1.0, 1.0, 1.0, 1.0, 10.0, 10.0, 10.0, 10.0, 10.0];
        assert_eq!(
            histogram(&values2, 10),
            vec![
                (1.0, 5),
                (2.0, 0),
                (3.0, 0),
                (4.0, 0),
                (5.0, 0),
                (6.0, 0),
                (7.0, 0),
                (8.0, 0),
                (9.0, 0),
                (10.0, 5)
            ]
        );
        assert_eq!(histogram(&values2, 2), vec![(1.0, 5), (10.0, 5)]);
    }

    #[test]
    fn test_histogram_equal_and_empty_values() {
        assert_eq!(histogram(&[0.05], 11), vec![(0.05, 1)]);
        assert_eq!(histogram(&[0.05; 4], 11), vec![(0.05, 4)]);

        let empty = histogram(&[], 11);
        assert_eq!(empty.len(), 11);
        assert!(empty.iter().all(|(k, v)| k.is_nan() && *v == 0));
    }
}
