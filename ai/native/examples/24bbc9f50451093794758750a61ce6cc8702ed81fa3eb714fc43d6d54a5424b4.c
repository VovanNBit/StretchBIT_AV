
void sym.cases.dll_deposit(double param_1, int64_t param_2, int32_t param_3)
{
    *(double *)(param_2 + (int64_t)param_3 * 8) = param_1 + 0.25;
    return;
}
