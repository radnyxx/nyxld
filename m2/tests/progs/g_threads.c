/* Static glibc + threads: exercises TLS setup (which reads PT_TLS via AT_PHDR) and clone(). */
#include <pthread.h>
#include <stdio.h>

static __thread int tls_counter = 100;

static void *worker(void *arg)
{
	tls_counter += *(int *)arg;
	return (void *)(long)tls_counter;
}

int main(void)
{
	pthread_t t[3];
	int args[3] = {1, 2, 3};
	long sum = 0;
	for (int i = 0; i < 3; i++)
		pthread_create(&t[i], 0, worker, &args[i]);
	for (int i = 0; i < 3; i++) {
		void *r;
		pthread_join(t[i], &r);
		sum += (long)r;
	}
	printf("main tls=%d threads sum=%ld\n", tls_counter, sum);
	return 0;
}
