#include <stdio.h>
#include <stdlib.h>
#include "stats.h"

int main(int argc, char **argv)
{
    int values[MAX_ITEMS];
    int i, n = argc > 1 ? atoi(argv[1]) : 8;
    n = clamp(n, 1, MAX_ITEMS);
    for (i = 0; i < n; i++) {
        values[i] = i * 3;
        record(values[i]);
    }
    report("above threshold", count_above(values, n));
    report("fib", (int)fib(n));
    printf("mean %f\n", mean(values, n));
    printf("apply %d\n", apply(twice, n));
    puts("done");
    return 0;
}
