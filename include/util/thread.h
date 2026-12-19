#ifndef UTIL_THREAD_H
#define UTIL_THREAD_H

#include <pthread.h>

/*
 * Threads
 *
 * Every thread the server starts runs on a stack of THREAD_STACK_SIZE. It's set
 * here, not left to the C library, because the libraries' defaults are 64 times
 * apart: musl's, on the Alpine image, is 128 KiB, and glibc's follows the stack
 * limit, usually 8 MiB. Left to them, a deep request path could pass every test on
 * glibc and overflow only in production, which takes the whole process down. A
 * stack is address space: its pages are committed as they're touched, so room to
 * spare costs nothing until it's used.
 */
#define THREAD_STACK_SIZE (1024 * 1024)

/*
 * pthread_create on a stack of THREAD_STACK_SIZE, with default attributes otherwise.
 *
 * Returns: 0, or an error number as pthread_create's are (errno isn't set)
 */
static inline int thread_create(pthread_t *thread, void *(*start)(void *), void *arg) {
    pthread_attr_t attr;
    int rc = pthread_attr_init(&attr);
    if (rc != 0) return rc;
    rc = pthread_attr_setstacksize(&attr, THREAD_STACK_SIZE);
    if (rc == 0) rc = pthread_create(thread, &attr, start, arg);
    pthread_attr_destroy(&attr);
    return rc;
}

#endif /* UTIL_THREAD_H */
