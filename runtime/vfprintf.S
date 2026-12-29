/* muslの浮動小数点書式はx87を使う。printf系の共通入口でゲストの
 * スタックを退避し、空のx87スタックで書式変換を実行する。 */
.text
.globl __wrap_vfprintf
.type __wrap_vfprintf,@function
__wrap_vfprintf:
    sub $520, %rsp
    fxsave64 (%rsp)
    fninit
    call __real_vfprintf
    fxrstor64 (%rsp)
    add $520, %rsp
    ret
.size __wrap_vfprintf, .-__wrap_vfprintf
.section .note.GNU-stack,"",@progbits
