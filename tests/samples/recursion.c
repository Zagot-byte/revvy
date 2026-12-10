/* recursion.c — mutual and self recursion test.
 * Compile: gcc -O0 -g -o recursion recursion.c
 */
#include <stdio.h>

/* Self recursion: factorial */
static long factorial(int n) {
    if (n <= 1) return 1;
    return n * factorial(n - 1);
}

/* Mutual recursion: even/odd */
static int is_even(unsigned int n);
static int is_odd(unsigned int n);

static int is_even(unsigned int n) {
    if (n == 0) return 1;
    return is_odd(n - 1);
}

static int is_odd(unsigned int n) {
    if (n == 0) return 0;
    return is_even(n - 1);
}

/* Fibonacci — doubly recursive */
static long fib(int n) {
    if (n <= 1) return n;
    return fib(n - 1) + fib(n - 2);
}

int main(void) {
    printf("5! = %ld\n", factorial(5));
    printf("is_even(10) = %d\n", is_even(10));
    printf("fib(10) = %ld\n", fib(10));
    return 0;
}
