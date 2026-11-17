use rev_core::domain::symbol::FunctionSymbol;

#[test]
fn test_function_symbol_display_name() {
    let sym1 = FunctionSymbol {
        address: 0x401000,
        size: 64,
        raw_name: "_ZN4test4funcEv".to_string(),
        demangled_name: Some("test::func()".to_string()),
    };
    assert_eq!(sym1.display_name(), "test::func()");

    let sym2 = FunctionSymbol {
        address: 0x401040,
        size: 32,
        raw_name: "c_func".to_string(),
        demangled_name: None,
    };
    assert_eq!(sym2.display_name(), "c_func");
}
