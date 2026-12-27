use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

use aegisq::hazmat::mlkem::math::field::FieldElement;
use aegisq::hazmat::mlkem::math::ntt::{ntt, ntt_inverse, ntt_multiply};
use aegisq::hazmat::mlkem::params::N;

fn make_test_poly() -> [FieldElement; N] {
    let mut p = [FieldElement::new(0); N];
    for (i, c) in p.iter_mut().enumerate() {
        *c = FieldElement::new(i as u16);
    }
    p
}

fn bench_ntt(c: &mut Criterion) {
    let mut group = c.benchmark_group("ntt");
    group.throughput(Throughput::Bytes((N * 2) as u64));
    group.bench_function(BenchmarkId::from_parameter("forward"), |b| {
        b.iter(|| {
            let mut p = make_test_poly();
            ntt(&mut p);
        });
    });
    group.finish();
}

fn bench_ntt_inverse(c: &mut Criterion) {
    let mut group = c.benchmark_group("ntt_inverse");
    group.throughput(Throughput::Bytes((N * 2) as u64));
    group.bench_function(BenchmarkId::from_parameter("inverse"), |b| {
        b.iter(|| {
            let mut p = make_test_poly();
            ntt_inverse(&mut p);
        });
    });
    group.finish();
}

fn bench_ntt_multiply(c: &mut Criterion) {
    let mut group = c.benchmark_group("ntt_multiply");
    group.throughput(Throughput::Bytes((N * 2) as u64));
    group.bench_function(BenchmarkId::from_parameter("full"), |b| {
        b.iter(|| {
            let a = make_test_poly();
            let b_poly = make_test_poly();
            let mut result = [FieldElement::new(0); N];
            ntt_multiply(&a, &b_poly, &mut result);
        });
    });
    group.finish();
}

fn bench_ntt_throughput_elements(c: &mut Criterion) {
    let mut group = c.benchmark_group("ntt_throughput");
    group.throughput(Throughput::Elements(N as u64));
    group.bench_function(BenchmarkId::from_parameter("forward"), |b| {
        b.iter(|| {
            let mut p = make_test_poly();
            ntt(&mut p);
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_ntt,
    bench_ntt_inverse,
    bench_ntt_multiply,
    bench_ntt_throughput_elements,
);
criterion_main!(benches);
