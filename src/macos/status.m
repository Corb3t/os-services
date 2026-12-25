#include <Carbon/Carbon.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <Foundation/Foundation.h>
#include <IOKit/ps/IOPSKeys.h>
#include <IOKit/ps/IOPowerSources.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>

void macos_status_session(int *locked_out, int *sensitive_out) {
    *locked_out = -1;
    *sensitive_out = -1;
    Boolean secure = IsSecureEventInputEnabled();
    CFDictionaryRef dict = CGSessionCopyCurrentDictionary();
    if (dict != NULL) {
        const void *val = CFDictionaryGetValue(dict, CFSTR("CGSSessionScreenIsLocked"));
        if (val != NULL && CFGetTypeID(val) == CFBooleanGetTypeID()) {
            *locked_out = CFBooleanGetValue((CFBooleanRef)val) ? 1 : 0;
        } else {
            *locked_out = 0;
        }
        CFRelease(dict);
    }
    *sensitive_out = (*locked_out == 1 || secure) ? 1 : 0;
}

int macos_status_thermal_state(void) {
    @autoreleasepool {
        switch ([[NSProcessInfo processInfo] thermalState]) {
            case NSProcessInfoThermalStateNominal:
                return 1;
            case NSProcessInfoThermalStateFair:
                return 2;
            case NSProcessInfoThermalStateSerious:
                return 3;
            case NSProcessInfoThermalStateCritical:
                return 4;
            default:
                return 0;
        }
    }
}

void macos_status_power(int *on_ac_out, int *charging_out, int *battery_pct_out) {
    *on_ac_out = -1;
    *charging_out = -1;
    *battery_pct_out = -1;
    CFTypeRef blob = IOPSCopyPowerSourcesInfo();
    if (blob == NULL) {
        return;
    }
    CFStringRef provider = IOPSGetProvidingPowerSourceType(blob);
    if (provider != NULL) {
        *on_ac_out = CFEqual(provider, CFSTR(kIOPSACPowerValue)) ? 1 : 0;
    }
    CFArrayRef list = IOPSCopyPowerSourcesList(blob);
    if (list != NULL) {
        if (CFArrayGetCount(list) > 0) {
            CFDictionaryRef desc =
                IOPSGetPowerSourceDescription(blob, CFArrayGetValueAtIndex(list, 0));
            if (desc != NULL) {
                const void *chg = CFDictionaryGetValue(desc, CFSTR(kIOPSIsChargingKey));
                if (chg != NULL && CFGetTypeID(chg) == CFBooleanGetTypeID()) {
                    *charging_out = CFBooleanGetValue((CFBooleanRef)chg) ? 1 : 0;
                }
                const void *cur_v = CFDictionaryGetValue(desc, CFSTR(kIOPSCurrentCapacityKey));
                const void *max_v = CFDictionaryGetValue(desc, CFSTR(kIOPSMaxCapacityKey));
                int cur = 0, max = 0;
                if (cur_v != NULL && max_v != NULL &&
                    CFGetTypeID(cur_v) == CFNumberGetTypeID() &&
                    CFGetTypeID(max_v) == CFNumberGetTypeID() &&
                    CFNumberGetValue((CFNumberRef)cur_v, kCFNumberIntType, &cur) &&
                    CFNumberGetValue((CFNumberRef)max_v, kCFNumberIntType, &max) &&
                    max > 0) {
                    int pct = (cur * 100) / max;
                    if (pct < 0) pct = 0;
                    if (pct > 100) pct = 100;
                    *battery_pct_out = pct;
                }
            }
        }
        CFRelease(list);
    }
    CFRelease(blob);
}

int macos_status_default_iface(char *buf, size_t cap) {
    if (buf == NULL || cap == 0) {
        return 0;
    }
    SCDynamicStoreRef store =
        SCDynamicStoreCreate(NULL, CFSTR("ipkvm-os-services"), NULL, NULL);
    if (store == NULL) {
        return 0;
    }
    int ok = 0;
    CFPropertyListRef ipv4 =
        SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv4"));
    if (ipv4 != NULL) {
        if (CFGetTypeID(ipv4) == CFDictionaryGetTypeID()) {
            const void *primary =
                CFDictionaryGetValue((CFDictionaryRef)ipv4, CFSTR("PrimaryInterface"));
            if (primary != NULL && CFGetTypeID(primary) == CFStringGetTypeID()) {
                ok = CFStringGetCString((CFStringRef)primary, buf, (CFIndex)cap,
                                        kCFStringEncodingUTF8)
                         ? 1
                         : 0;
            }
        }
        CFRelease(ipv4);
    }
    CFRelease(store);
    return ok;
}

int macos_status_net_counters(const char *ifname, uint64_t *rx_bytes, uint64_t *tx_bytes) {
    if (ifname == NULL || rx_bytes == NULL || tx_bytes == NULL) {
        return 0;
    }
    struct ifaddrs *head = NULL;
    if (getifaddrs(&head) != 0 || head == NULL) {
        return 0;
    }
    int found = 0;
    for (struct ifaddrs *ifa = head; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr != NULL && ifa->ifa_addr->sa_family == AF_LINK &&
            ifa->ifa_name != NULL && strcmp(ifa->ifa_name, ifname) == 0 &&
            ifa->ifa_data != NULL) {
            const struct if_data *d = (const struct if_data *)ifa->ifa_data;
            *rx_bytes = d->ifi_ibytes;
            *tx_bytes = d->ifi_obytes;
            found = 1;
            break;
        }
    }
    freeifaddrs(head);
    return found;
}
