/* Deliberately unsafe QNX robot controller: every PulseCheck rule fires. */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/neutrino.h>
#include <time.h>

static pthread_mutex_t state_lock = PTHREAD_MUTEX_INITIALIZER;
static int chid;

static const struct sigevent *encoder_isr(void *area, int id) {
    char *buf = malloc(256);              /* allocation in ISR */
    printf("encoder tick\n");             /* blocking stdio in ISR */
    free(buf);
    return NULL;
}

static void *control_thread(void *arg) {
    struct _pulse pulse;
    while (1) {
        MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL);
        printf("got pulse\n");            /* stdio in RT loop, code ignored */
    }
    return NULL;
}

static void *spin_thread(void *arg) {
    while (1) {                           /* busy loop, never blocks */
        /* poll encoder register */
    }
    return NULL;
}

int main(void) {
    pthread_t t1, t2;
    timer_t timer;
    struct sigevent event;
    struct itimerspec spec;

    ThreadCtl(_NTO_TCTL_IO, NULL);
    chid = ChannelCreate(0);
    InterruptAttach(10, encoder_isr, NULL, 0, 0);

    event.sigev_notify = SIGEV_SIGNAL;    /* signal, not pulse */
    timer_create(CLOCK_REALTIME, &event, &timer);
    spec.it_value.tv_sec = 1;
    spec.it_interval.tv_sec = 1;
    timer_settime(timer, 0, &spec, NULL);

    pthread_mutex_init(&state_lock, NULL); /* no priority inheritance */
    pthread_create(&t1, NULL, control_thread, NULL); /* default priority */
    pthread_create(&t2, NULL, spin_thread, NULL);
    pause();
    return 0;
}
