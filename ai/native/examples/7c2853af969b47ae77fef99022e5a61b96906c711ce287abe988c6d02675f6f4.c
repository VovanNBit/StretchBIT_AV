
void sym.cases.dll_scatter(int64_t arg1, int64_t arg2, int64_t arg3)
{
    float in_XMM0_Da;
    
    if (0 < (int32_t)arg3) {
        *(int32_t *)(arg2 + -4 + (int64_t)(int32_t)arg3 * 4) = (int32_t)(in_XMM0_Da * 3.0);
    }
    return;
}
