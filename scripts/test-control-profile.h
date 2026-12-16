/* In-memory profile for isolated local control tests. */
static int writes;
json_object *fp_config_sync_apps(void) { return NULL; }
const char *fp_config_sync_apply_apps(fastp2p_client *c, json_object *root, json_object *apps) {
    (void)c; (void)root; (void)apps;
    return "no live client";
}
json_object *fastp2p_profile_read(const char *path) {
    if (strstr(path, ".ui-state"))
        return json_tokener_parse("{\"connect\":false}");
    return json_tokener_parse("{\"network\":{\"ServerHost\":\"private.invalid\",\"Token\":1}}");
}
int fastp2p_runtime_prepare(const char *path) {
    (void)path;
    return 0;
}
int fastp2p_profile_write_machine(const char *path, const char *text) {
    (void)path;
    (void)text;
    ++writes;
    return 0;
}
int fastp2p_profile_write(const char *path, const char *text) {
    return fastp2p_profile_write_machine(path, text);
}
