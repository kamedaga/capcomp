#pragma once

// Every Task starts here after relocation, including fork children.
extern "C" int capcomp_main(int argc, char **argv);

// Save the native UTCB before lending GS to the guest.
struct l4_utcb_t;
extern "C" void capcomp_bind_utcb(l4_utcb_t *utcb);

// True only when all loaded modules declare the x87-preserving ABI.
extern "C" bool capcomp_preserves_x87_state();

// The first module supplies capcomp_main. Every Task maps the same ordered set.
inline constexpr char const *Module_caps[] = {
    "comp_module", "comp_module2", "comp_module3", "comp_module4",
    "comp_module5", "comp_module6", "comp_module7", "comp_module8"
};
