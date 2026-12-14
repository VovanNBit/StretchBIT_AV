/* Trusted, self-contained measurement corpus. No CRT, DLL entry point or imports.
 * The benchmark never loads or executes this DLL.
 * Exported/noinline roots remain addressable at /Od, /O1 and /O2.
 */
#define API __declspec(dllexport) __declspec(noinline)

/* Compiler marker for floating-point instructions, normally supplied by the CRT.
 * Defining it does not add executable initialization code.
 */
int _fltused = 0;

struct Record {
    unsigned char tag;
    int value;
    long long total;
};

API int choose_min(int a, int b)
{
    return a < b ? a : b;
}

API int sum_values(const int *values, unsigned count)
{
    int total = 0;
    unsigned i;
    for (i = 0; i < count; ++i) {
        total += values[i];
    }
    return total;
}

API int read_padded(const struct Record *record)
{
    return record->value;
}

API void update_record(struct Record *record, int value)
{
    record->value = value;
    record->total += value;
}

API int dispatch(int operation, int value)
{
    switch (operation) {
    case 0: return value + 1;
    case 3: return value - 2;
    case 7: return value * 3;
    case 11: return value / 2;
    default: return -1;
    }
}

API unsigned recursive_sum(unsigned count)
{
    if (count == 0) {
        return 0;
    }
    return count + recursive_sum(count - 1);
}

API int call_chain(const struct Record *record, int limit)
{
    return choose_min(read_padded(record), limit);
}

API int tail_forward(const struct Record *record)
{
    return read_padded(record);
}

API int stack_mix(int seed)
{
    volatile int slots[16];
    int i, total = 0;
    for (i = 0; i < 16; ++i) {
        slots[i] = seed + i;
    }
    for (i = 0; i < 16; ++i) {
        total += slots[15 - i];
    }
    return total;
}

static __forceinline unsigned rotate_byte(unsigned value)
{
    return (value << 8) | (value >> 24);
}

API unsigned inline_transform(unsigned value)
{
    return rotate_byte(value) ^ 0x13579bdfU;
}

API int indirect_apply(int (*callback)(int, int), int a, int b)
{
    return callback(a, b);
}

API double weighted_value(double a, double b, int scale)
{
    return (a + b) * scale;
}
