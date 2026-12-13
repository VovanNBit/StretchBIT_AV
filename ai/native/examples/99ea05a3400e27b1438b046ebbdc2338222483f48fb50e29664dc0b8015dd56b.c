
void sym.cases.dll_scatter(float param_1, int64_t param_2, int32_t param_3)
{
    if (0 < param_3) {
        *(int32_t *)(param_2 + -4 + (int64_t)param_3 * 4) = (int32_t)(param_1 * 3.0);
    }
    return;
}
