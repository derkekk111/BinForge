#ifndef STATS_H
#define STATS_H

#define MAX_ITEMS 16

struct counter {
    int hits;
    long total;
};

extern int g_threshold;
extern struct counter g_counter;

int clamp(int value, int lo, int hi);
long fib(int n);
double mean(const int *values, int count);
int count_above(const int *values, int count);
void record(int value);
int apply(int (*op)(int), int value);
int twice(int value);
void report(const char *label, int value);

#endif
