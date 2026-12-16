#ifndef FASTP2P_UI_CONTROL_H
#define FASTP2P_UI_CONTROL_H
#include "fastp2p.h"
#include <json-c/json.h>
/* All entry points run on the client's owning thread. */
int fp_ui_begin(const char *profile, const char *socket_path, int system);
int fp_ui_wanted(void);
/* Zero selects the native TUN. Positive values select a loopback SOCKS5 listener. */
int fp_ui_socks_port(void);
void fp_ui_access_failed(void);
struct fp_access;
void fp_ui_set_access(struct fp_access *access);
void fp_ui_failed(void);
void fp_ui_login_result(int denied);
void fp_ui_tick(fastp2p_client *client, int wait);
void fp_ui_close(void);
const char *fp_ui_ping(fastp2p_client *client, const char *peer);
const char *fp_ui_node_maintenance(fastp2p_client *, const char *, const char *);
void fp_ui_node_trace(const fastp2p_client *client, json_object *reply);
void fp_ui_add_site_details(const fastp2p_client *client, json_object *status);
void fp_ui_add_network_status(const fastp2p_client *client, json_object *status);
const char *fp_ui_forward_state(const fastp2p_client *, int udp, int port);
int fp_ui_forward_available(const char *bind_ip, int udp, uint16_t port);
#endif
