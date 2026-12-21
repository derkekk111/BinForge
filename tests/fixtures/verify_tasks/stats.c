#include <stdio.h>
#include <string.h>
#include "stats.h"

int g_threshold = 10;
struct counter g_counter;
static int g_calls;

static int bump(int amount)
{
    g_calls += amount;
    return g_calls;
}

int clamp(int value, int lo, int hi)
{
    if (value < lo)
        return lo;
    if (value > hi)
        return hi;
    return value;
}

long fib(int n)
{
    if (n < 2)
        return n;
    return fib(n - 1) + fib(n - 2);
}

double mean(const int *values, int count)
{
    double sum = 0.0;
    int i;
    if (count <= 0)
        return 0.0;
    for (i = 0; i < count; i++)
        sum += values[i];
    return sum / count;
}

int count_above(const int *values, int count)
{
    int i, n = 0;
    for (i = 0; i < count && i < MAX_ITEMS; i++)
        if (values[i] > g_threshold)
            n++;
    bump(1);
    return n;
}

void record(int value)
{
    g_counter.hits++;
    g_counter.total += clamp(value, 0, 100);
}

int twice(int value)
{
    return value * 2;
}

int apply(int (*op)(int), int value)
{
    return op(value) + 1;
}

void report(const char *label, int value)
{
    if (strlen(label) > 8)
        printf("%.8s...: %d\n", label, value);
    else
        printf("%s: %d\n", label, value);
}
