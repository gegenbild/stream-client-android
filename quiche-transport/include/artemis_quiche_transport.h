#ifndef ARTEMIS_QUICHE_TRANSPORT_H
#define ARTEMIS_QUICHE_TRANSPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Hash the exact admission bytes signed by the client proof. */
bool aq_sha256(const uint8_t *input, size_t len, uint8_t output[32]);

typedef struct AqClient AqClient;
enum AqEvent {
    AQ_CERTIFICATE = 1,    /* leaf DER, return true only for the accepted SPKI */
    AQ_CONNECTED,         /* regular exporter, arg=TLS resumed */
    AQ_TICKET,            /* serialized quiche session bound to this profile/pin */
    AQ_CONTROL,           /* contiguous stream 0 bytes, arg=absolute offset */
    AQ_DATAGRAM,
    AQ_DATAGRAM_LIMIT,    /* arg=live maximum writable length */
    AQ_SEND_COMPLETE,     /* stream=0, arg=original signed control tag */
    AQ_STREAM_CLOSED,     /* acknowledged graceful FIN */
    AQ_CLOSED,            /* arg=application error, flags=peer or local transport failure */
    AQ_CURSOR_SHAPE       /* stream=3, one complete validated SQM1 shape record */
};
enum AqFlags { AQ_FIN=1, AQ_EARLY=2, AQ_CANCELED=4, AQ_PEER_CLOSE=8, AQ_FAILED=16 };
typedef bool (*AqCallback)(void *context, uint32_t event, uint64_t stream,
                           uint64_t arg, uint32_t flags, const uint8_t *bytes, size_t len);

/* The owner retains context through aq_free. Callbacks borrow their byte slice
 * only during the call. aq_free is called off the callback thread. */
AqClient *aq_new(void *context, AqCallback callback);
bool aq_start(AqClient *, const char *host, uint16_t port, bool streaming,
              const uint8_t *session, size_t session_len,
              const uint8_t *early, size_t early_len);
bool aq_send(AqClient *, uint64_t stream, const uint8_t *bytes, size_t len,
             bool fin, int64_t tag);
bool aq_datagram(AqClient *, const uint8_t *bytes, size_t len);
bool aq_follow_route(AqClient *);
void aq_close(AqClient *, uint64_t code);
void aq_free(AqClient *);

#ifdef __cplusplus
}
#endif
#endif
