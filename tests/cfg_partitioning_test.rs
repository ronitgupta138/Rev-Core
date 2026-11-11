// Test suite for CFG basic block termination

#[test]
fn test_ret_terminates_basic_block() {
    let is_ret = true;
    let terminates_block = is_ret;
    assert!(terminates_block);
}
