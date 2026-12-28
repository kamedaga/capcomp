#pragma once

// Every Task starts here after relocation, including fork children.
extern "C" int capcomp_main(int argc, char **argv);

// The first module supplies capcomp_main. Every Task maps the same ordered set.
inline constexpr char const *Module_caps[] = {
    "comp_module", "comp_module2", "comp_module3", "comp_module4",
    "comp_module5", "comp_module6", "comp_module7", "comp_module8"
};
