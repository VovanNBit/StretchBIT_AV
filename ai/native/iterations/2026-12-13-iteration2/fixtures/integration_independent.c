/* Независимые небольшие функции этапа6; образцы только компилируются/читаются. */
#define API __declspec(dllexport) __declspec(noinline)
int _fltused = 0; /* CRT не подключается; DLL не исполняется. */

API float shade(float x, int scale, float bias) {
    return (x - bias) / (float)(scale | 1);
}
API int above(double x, int limit) {
    return x > (double)limit;
}
API void deposit(double x, double *out, int index) {
    out[index] = x + 0.25;
}
API unsigned char *advance(double x, unsigned char *p, int step) {
    return p + (x > 0.0 ? step : 0);
}
API double hinge(double x, int mode) {
    return mode ? x * x : -x;
}
API double relay(double x, int bias) {
    return x - (double)bias;
}
API double cascade(double x, int bias) {
    double saved = x * 0.5;
    return relay(saved, bias) + x;
}
API int cascade_flag(double x, int bias) {
    return relay(x, bias) > x * 0.5;
}
API void scatter(float x, int *out, int count) {
    if (count > 0) out[count - 1] = (int)(x * 3.0f);
}
API int bit_lane(unsigned int value, int bias) {
    return (int)(value & 31u) + bias;
}
API int walk(const int *p, unsigned int index) {
    return p[index + 1] + p[0];
}
API int scratch(int n) {
    volatile int slots[4];
    slots[0] = n;
    slots[1] = n ^ 7;
    slots[2] = n + 3;
    slots[3] = slots[0] + slots[1];
    return slots[(unsigned int)n & 3u] + slots[2];
}
typedef double (__cdecl *Callback)(double, int);
API double opaque(double x, int bias, Callback callback) {
    return callback(x, bias) + x;
}
