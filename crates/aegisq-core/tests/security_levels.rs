use aegisq_core::kem::SecurityLevel;

#[test]
fn discovery_preserves_order_and_default() {
    use SecurityLevel::{MlKem512, MlKem768, MlKem1024};
    assert_eq!(SecurityLevel::all(), &[MlKem512, MlKem768, MlKem1024]);
    assert_eq!(SecurityLevel::default(), MlKem768);
}
