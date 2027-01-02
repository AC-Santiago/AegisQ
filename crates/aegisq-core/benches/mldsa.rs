use criterion::{Criterion, criterion_group, criterion_main};

use aegisq::{SignatureLevel, SigningKey};

fn bench(c: &mut Criterion) {
    for &level in SignatureLevel::all() {
        let key = SigningKey::generate(level).unwrap();
        let signature = key.sign(b"message", b"").unwrap();
        let id = |name| format!("{name}/{}", level.name());
        c.bench_function(&id("signing_key"), |b| {
            b.iter(|| SigningKey::generate(level))
        });
        c.bench_function(&id("sign"), |b| b.iter(|| key.sign(b"message", b"")));
        c.bench_function(&id("verify"), |b| {
            b.iter(|| key.verifying_key().verify(b"message", &signature, b""))
        });
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
