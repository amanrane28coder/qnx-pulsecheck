/* The same controller, written the QNX way: PulseCheck-clean. */
#include <pthread.h>
#include <sched.h>
#include <sys/neutrino.h>
#include <time.h>

#define PULSE_ENCODER (_PULSE_CODE_MINAVAIL + 1)

static pthread_mutex_t state_lock;
static int chid, coid;
static struct sigevent encoder_event;

static const struct sigevent *encoder_isr(void *area, int id) {
    /* ISR does the minimum: hand a pulse to the control thread. */
    return &encoder_event;
}

static void *control_thread(void *arg) {
    struct _pulse pulse;
    while (1) {
        MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL);
        switch (pulse.code) {
        case PULSE_ENCODER:
            pthread_mutex_lock(&state_lock);
            /* update controller state */
            pthread_mutex_unlock(&state_lock);
            break;
        case _PULSE_CODE_DISCONNECT:
            ConnectDetach(pulse.scoid);
            break;
        default:
            break;
        }
    }
    return NULL;
}

int main(void) {
    pthread_t t1;
    pthread_attr_t attr;
    pthread_mutexattr_t mattr;
    struct sched_param param;
    timer_t timer;
    struct sigevent event;
    struct itimerspec spec;

    ThreadCtl(_NTO_TCTL_IO, NULL);
    chid = ChannelCreate(0);
    coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    SIGEV_PULSE_INIT(&encoder_event, coid, 21, PULSE_ENCODER, 0);
    InterruptAttach(10, encoder_isr, NULL, 0, 0);

    SIGEV_PULSE_INIT(&event, coid, 20, PULSE_ENCODER, 0);
    timer_create(CLOCK_MONOTONIC, &event, &timer);
    spec.it_value.tv_sec = 1;
    spec.it_interval.tv_sec = 1;
    timer_settime(timer, 0, &spec, NULL);

    pthread_mutexattr_init(&mattr);
    pthread_mutexattr_setprotocol(&mattr, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(&state_lock, &mattr);

    pthread_attr_init(&attr);
    pthread_attr_setschedpolicy(&attr, SCHED_FIFO);
    param.sched_priority = 20;
    pthread_attr_setschedparam(&attr, &param);
    pthread_create(&t1, &attr, control_thread, NULL);
    pause();
    return 0;
}
