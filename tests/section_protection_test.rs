use rev_core::analysis::section_protection::SectionProtection;

#[test]
fn test_wx_violation() {
    let rwx = SectionProtection::new(true, true, true);
    assert!(rwx.is_wx_violation());

    let rx = SectionProtection::new(true, false, true);
    assert!(!rx.is_wx_violation());

    let rw = SectionProtection::new(true, true, false);
    assert!(!rw.is_wx_violation());
}
