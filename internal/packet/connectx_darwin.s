//go:build darwin

#include "textflag.h"

TEXT libc_connectx_trampoline<>(SB),NOSPLIT,$0-0
	JMP	libc_connectx(SB)

GLOBL	·libc_connectx_trampoline_addr(SB), RODATA, $8
DATA	·libc_connectx_trampoline_addr(SB)/8, $libc_connectx_trampoline<>(SB)
