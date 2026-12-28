//! REVIEW-ONLY MUTANT: the candidate suite always fails.
#[test]
fn deliberately_failing_test() {
    panic!("this candidate test always fails; it should never earn test_quality credit");
}
