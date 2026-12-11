#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
source ./install.sh
temporary=$(mktemp -d)
printf -v cleanup 'rm -rf -- %q' "$temporary"
trap "$cleanup" EXIT
scenario=valid

for sysstat_scenario in success repeat absent masked mixed inspect_failure unknown_state disable_failure \
    stop_failure mask_failure verify_failure still_active runtime_only; do
    (
        sysstat_directory="$temporary/sysstat-$sysstat_scenario"
        mkdir "$sysstat_directory"
        systemctl() {
            printf '%s\n' "$*" >> "$sysstat_directory/commands"
            local action=$1 unit
            shift
            if [[ $action == show ]]; then
                unit=$1
                [[ $unit == sysstat-collect.timer || $unit == sysstat-collect.service ]] || return 1
                if [[ ${3:-} == Id ]]; then
                    printf '%s\n' "$unit"
                elif [[ ${3:-} == LoadState ]]; then
                    case $sysstat_scenario in
                        inspect_failure) printf 'Fixture inspection failure.\n' >&2; return 1 ;;
                        unknown_state) printf 'error\n'; return 0 ;;
                        absent) printf 'not-found\n'; return 4 ;;
                        mixed) if [[ $unit == sysstat-collect.service ]]; then printf 'not-found\n'; return 4; fi ;;
                        masked|stop_failure) printf 'masked\n'; return 0 ;;
                    esac
                    if [[ -e $sysstat_directory/$unit.masked ]]; then printf 'masked\n'; else printf 'loaded\n'; fi
                else
                    [[ $sysstat_scenario != verify_failure ]] || { printf 'Fixture verification failure.\n' >&2; return 1; }
                    if [[ $sysstat_scenario == still_active ]]; then printf 'ActiveState=active\n'; else printf 'ActiveState=inactive\n'; fi
                    if [[ $sysstat_scenario == runtime_only ]]; then
                        printf 'UnitFileState=masked-runtime\n'
                    elif [[ -e $sysstat_directory/$unit.masked ]]; then
                        printf 'UnitFileState=masked\n'
                    else
                        printf 'UnitFileState=enabled\n'
                    fi
                fi
                return 0
            fi
            [[ $action == disable || $action == stop || $action == mask ]] || return 1
            [[ $sysstat_scenario != "${action}_failure" ]] || { printf 'Fixture %s failure.\n' "$action" >&2; return 1; }
            if [[ ${1:-} == --now ]]; then shift; fi
            for unit in "$@"; do
                [[ $unit == sysstat-collect.timer || $unit == sysstat-collect.service ]] || return 1
                if [[ $action == mask ]]; then : > "$sysstat_directory/$unit.masked"; fi
            done
        }
        if configure_sysstat_collection > "$sysstat_directory/stdout" 2> "$sysstat_directory/stderr"; then
            case $sysstat_scenario in success|repeat|absent|masked|mixed) ;; *) exit 1 ;; esac
            if [[ $sysstat_scenario == repeat ]]; then configure_sysstat_collection || exit 1; fi
            grep -Fxq 'mask sysstat-collect.timer sysstat-collect.service' "$sysstat_directory/commands"
            case $sysstat_scenario in
                absent) ! grep -Eq '^(disable|stop) ' "$sysstat_directory/commands" ;;
                masked) grep -Fxq 'stop sysstat-collect.timer' "$sysstat_directory/commands"; grep -Fxq 'stop sysstat-collect.service' "$sysstat_directory/commands" ;;
                mixed) grep -Fxq 'disable sysstat-collect.timer' "$sysstat_directory/commands" ;;
                *) grep -Fxq 'disable sysstat-collect.timer sysstat-collect.service' "$sysstat_directory/commands" ;;
            esac
        else
            case $sysstat_scenario in success|repeat|absent|masked|mixed) cat "$sysstat_directory/stderr" >&2; exit 1 ;; esac
            [[ -s $sysstat_directory/stderr ]]
        fi
    )
done
printf 'Sysstat collection stop/disable, persistent masks, absent/mixed units, repeats and failure tests passed (mocked systemd).\n'

for apparmor_scenario in success repeat absent existing_pin reboot reboot_numeric unknown_kernel missing_parameter active_lsm \
    grub_failure bad_grub conflicting_grub missing_grub symlink_grub symlink_pin symlink_profiles \
    directory_failure grub_write_failure disable_failure mask_failure verify_failure; do
    (
        apparmor_directory="$temporary/apparmor-$apparmor_scenario"
        apparmor_root="$apparmor_directory/root"
        mkdir -p "$apparmor_root/etc/default/grub.d" "$apparmor_root/etc/apt/preferences.d" \
            "$apparmor_root/boot/grub" "$apparmor_root/sys/module/apparmor/parameters" \
            "$apparmor_root/sys/kernel/security" "$apparmor_root/etc/apparmor.d" \
            "$apparmor_root/var/cache/apparmor" "$apparmor_root/var/lib/apparmor" \
            "$apparmor_root/usr/share/apparmor"
        printf 'original grub\n' > "$apparmor_root/etc/default/grub"
        printf 'original drop-in\n' > "$apparmor_root/etc/default/grub.d/99-netcontrol-apparmor.cfg"
        printf 'linux /boot/vmlinuz root=synthetic ro\n' > "$apparmor_root/boot/grub/grub.cfg"
        printf 'N\n' > "$apparmor_root/sys/module/apparmor/parameters/enabled"
        printf 'capability,landlock,yama\n' > "$apparmor_root/sys/kernel/security/lsm"
        printf 'custom profile\n' > "$apparmor_root/etc/apparmor.d/custom"
        for apparmor_data in var/cache/apparmor var/lib/apparmor usr/share/apparmor; do
            printf 'retained state\n' > "$apparmor_root/$apparmor_data/custom"
        done
        printf 'retained\n' > "$apparmor_root/etc/apt/preferences.d/10-unrelated"
        case $apparmor_scenario in
            existing_pin) printf 'existing preferences\n' > "$apparmor_root/etc/apt/preferences.d/99-netcontrol-no-apparmor" ;;
            reboot) printf 'Y\n' > "$apparmor_root/sys/module/apparmor/parameters/enabled" ;;
            reboot_numeric) printf '1\n' > "$apparmor_root/sys/module/apparmor/parameters/enabled" ;;
            unknown_kernel) printf 'unknown\n' > "$apparmor_root/sys/module/apparmor/parameters/enabled" ;;
            missing_parameter) rm "$apparmor_root/sys/module/apparmor/parameters/enabled" ;;
            active_lsm) printf 'capability,apparmor,yama\n' > "$apparmor_root/sys/kernel/security/lsm" ;;
            absent) rm -r "$apparmor_root/sys/module/apparmor" ;;
            missing_grub) rm "$apparmor_root/etc/default/grub" ;;
            symlink_grub)
                rm "$apparmor_root/etc/default/grub.d/99-netcontrol-apparmor.cfg"
                ln -s "$apparmor_root/etc/default/grub" "$apparmor_root/etc/default/grub.d/99-netcontrol-apparmor.cfg" ;;
            symlink_pin) ln -s 10-unrelated "$apparmor_root/etc/apt/preferences.d/99-netcontrol-no-apparmor" ;;
            symlink_profiles)
                mv "$apparmor_root/etc/apparmor.d" "$apparmor_directory/profiles"
                ln -s "$apparmor_directory/profiles" "$apparmor_root/etc/apparmor.d" ;;
        esac
        dpkg-query() {
            printf 'query\n' >> "$apparmor_directory/commands"
            printf 'Unexpected package query during AppArmor disablement.\n' >&2
            return 1
        }
        apt-get() {
            printf 'apt %s\n' "$*" >> "$apparmor_directory/commands"
            printf 'Unexpected package operation during AppArmor disablement.\n' >&2
            return 1
        }
        apt-cache() {
            printf 'candidate\n' >> "$apparmor_directory/commands"
            printf 'Unexpected APT policy query during AppArmor disablement.\n' >&2
            return 1
        }
        update-grub() {
            printf 'grub\n' >> "$apparmor_directory/commands"
            [[ $apparmor_scenario != grub_failure ]] || { printf 'Fixture GRUB failure.\n' >&2; return 1; }
            case $apparmor_scenario in
                bad_grub) printf 'linux /boot/vmlinuz root=synthetic\n' ;;
                conflicting_grub) printf 'linux /boot/vmlinuz apparmor=0 apparmor=1\n' ;;
                *) printf 'linux /boot/vmlinuz apparmor=1 root=synthetic apparmor=0\nlinuxefi /boot/vmlinuz-old root=synthetic apparmor=0\n' ;;
            esac > "$apparmor_root/boot/grub/grub.cfg"
        }
        systemctl() {
            printf 'systemctl %s\n' "$*" >> "$apparmor_directory/commands"
            case $1 in
                show)
                    if [[ ${4:-} == Id ]]; then
                        printf '%s\n' "$2"
                    elif [[ ${4:-} == LoadState ]]; then
                        if [[ -e $apparmor_directory/masked ]]; then printf 'masked\n'
                        elif [[ $apparmor_scenario == absent ]]; then printf 'not-found\n'; return 4
                        else printf 'loaded\n'; fi
                    elif [[ $apparmor_scenario == verify_failure ]]; then
                        printf 'ActiveState=active\nUnitFileState=masked-runtime\n'
                    else
                        printf 'ActiveState=inactive\nUnitFileState=masked\n'
                    fi ;;
                disable|stop)
                    [[ $apparmor_scenario != disable_failure ]] || { printf 'Fixture disable failure.\n' >&2; return 1; } ;;
                mask)
                    [[ $apparmor_scenario != mask_failure ]] || { printf 'Fixture mask failure.\n' >&2; return 1; }
                    : > "$apparmor_directory/masked" ;;
                *) return 1 ;;
            esac
        }
        install() {
            case $apparmor_scenario:${*: -1} in
                directory_failure:"$apparmor_root/etc/default/grub.d"|\
                grub_write_failure:"$apparmor_root/etc/default/grub.d/99-netcontrol-apparmor.cfg")
                    printf 'Fixture AppArmor persistence failure.\n' >&2; return 1 ;;
            esac
            local -a arguments=()
            while [[ $# -gt 0 ]]; do
                case $1 in
                    -o|-g)
                        [[ ${2:-} == root ]] || { printf 'Expected root ownership.\n' >&2; return 1; }
                        shift 2 ;;
                    *) arguments+=("$1"); shift ;;
                esac
            done
            command install "${arguments[@]}"
        }
        if installer_step 'Disabling AppArmor' configure_apparmor "$apparmor_root" > "$apparmor_directory/stdout" 2> "$apparmor_directory/stderr"; then
            case $apparmor_scenario in success|repeat|absent|existing_pin|symlink_pin|symlink_profiles|reboot|reboot_numeric|active_lsm) ;; *) printf 'Unexpected AppArmor success: %s\n' "$apparmor_scenario" >&2; exit 1 ;; esac
            if [[ $apparmor_scenario == repeat ]]; then configure_apparmor "$apparmor_root" || exit 1; fi
            grep -Fxq 'systemctl mask apparmor.service' "$apparmor_directory/commands"
            [[ -f $apparmor_directory/masked ]]
            [[ $(stat -c %a "$apparmor_root/etc/default/grub.d/99-netcontrol-apparmor.cfg") == 644 ]]
            case $apparmor_scenario in
                reboot|reboot_numeric|active_lsm)
                    grep -Fq '[WARN] AppArmor is still enabled' "$apparmor_directory/stderr"
                    grep -Fq 'continue without rebooting' "$apparmor_directory/stderr"
                    grep -Fq 'you may defer this reboot' "$apparmor_directory/stderr"
                    grep -Fq 'No installer rerun is needed' "$apparmor_directory/stderr"
                    grep -Fq 'apparmor=0' "$apparmor_root/etc/default/grub.d/99-netcontrol-apparmor.cfg" ;;
                *) ! grep -Fq '[WARN]' "$apparmor_directory/stderr" ;;
            esac
        else
            case $apparmor_scenario in success|repeat|absent|existing_pin|symlink_pin|symlink_profiles|reboot|reboot_numeric|active_lsm) cat "$apparmor_directory/stderr" >&2; exit 1 ;; esac
            [[ -s $apparmor_directory/stderr ]]
            case $apparmor_scenario in
                unknown_kernel|missing_parameter)
                    ! grep -q '^systemctl ' "$apparmor_directory/commands"
                    [[ -f $apparmor_root/etc/apparmor.d/custom ]] ;;
                grub_failure|bad_grub|conflicting_grub)
                    [[ $(< "$apparmor_root/etc/default/grub.d/99-netcontrol-apparmor.cfg") == 'original drop-in' ]]
                    ! grep -q '^systemctl ' "$apparmor_directory/commands" ;;
            esac
        fi
        [[ $(< "$apparmor_root/etc/apparmor.d/custom") == 'custom profile' ]]
        for apparmor_data in var/cache/apparmor var/lib/apparmor usr/share/apparmor; do
            [[ $(< "$apparmor_root/$apparmor_data/custom") == 'retained state' ]]
        done
        [[ $(< "$apparmor_root/etc/apt/preferences.d/10-unrelated") == retained ]]
        if [[ $apparmor_scenario == existing_pin ]]; then
            [[ $(< "$apparmor_root/etc/apt/preferences.d/99-netcontrol-no-apparmor") == 'existing preferences' ]]
        elif [[ $apparmor_scenario == symlink_pin ]]; then
            [[ -L $apparmor_root/etc/apt/preferences.d/99-netcontrol-no-apparmor ]]
        else
            [[ ! -e $apparmor_root/etc/apt/preferences.d/99-netcontrol-no-apparmor ]]
        fi
        if [[ $apparmor_scenario == missing_grub ]]; then
            [[ ! -e $apparmor_root/etc/default/grub ]]
        else
            [[ $(< "$apparmor_root/etc/default/grub") == 'original grub' ]]
        fi
        ! grep -Eq '^(apt |query$|candidate$)' "$apparmor_directory/commands" 2>/dev/null
    )
done
python3 - <<'PY'
from pathlib import Path
install = Path("install.sh").read_text()
main = install[install.index("\nmain() {"):]
assert main.index("'Installing prerequisites'") < main.index('prepare_cached_prebuilt "$work"') < main.index("management_address=$(prepare_network_plan") < main.index("'Disabling AppArmor'")
assert 'installer_step \'Downloading and verifying' not in main
upgrade = Path("upgrade.sh").read_text()
deployment = upgrade[upgrade.index("\ndeploy_upgrade() {"):upgrade.index("\nmain() {")]
assert "configure_apparmor && configure_conntrack" in deployment
assert deployment.index("configure_apparmor") < deployment.index('upgrade_binary "$binary"')
PY
printf 'AppArmor deferred reboot warnings, service masks, package/profile/cache/APT preservation, repeat and failure tests passed (mocked host operations).\n'

for ntp_scenario in success repeat absent masked runtime_mask mixed inspect_failure unknown_state \
    disable_failure stop_failure mask_failure verify_failure still_active runtime_only \
    unmanaged process_failure alias alias_repeat id_failure empty_id; do
    (
        ntp_directory="$temporary/ntp-$ntp_scenario"
        mkdir "$ntp_directory"
        ntp_units=(
            systemd-timesyncd.service chrony.service chronyd.service
            ntp.service ntpd.service ntpsec.service openntpd.service busybox-ntpd.service
            ntpdate.service ntpdate.timer ntpdate-debian.service
            sntp.service sntp.timer ntpdig.service ntpdig.timer
        )
        systemctl() {
            printf '%s\n' "$*" >> "$ntp_directory/commands"
            local operation=$1 unit=$2
            shift
            if [[ $operation == show ]]; then
                [[ " ${ntp_units[*]} " == *" $unit "* ]] || return 1
                if [[ $3 == Id ]]; then
                    case $ntp_scenario in
                        id_failure) printf 'Fixture identity failure.\n' >&2; return 1 ;;
                        empty_id) return 0 ;;
                    esac
                    if [[ $ntp_scenario == alias* && $unit == chronyd.service ]]; then
                        printf 'chrony.service\n'
                    else
                        printf '%s\n' "$unit"
                    fi
                elif [[ $3 == LoadState ]]; then
                    case $ntp_scenario in
                        inspect_failure) printf 'Fixture inspection failure.\n' >&2; return 1 ;;
                        unknown_state) printf 'error\n'; return 0 ;;
                        absent) printf 'not-found\n'; return 4 ;;
                        mixed)
                            if [[ $unit == ntpdate.timer ]]; then printf 'not-found\n'; return 4; fi ;;
                    esac
                    if [[ -e $ntp_directory/$unit.masked || $ntp_scenario == masked ||
                          $ntp_scenario == runtime_mask || $ntp_scenario == stop_failure ]]; then
                        printf 'masked\n'
                    else
                        printf 'loaded\n'
                    fi
                else
                    [[ $ntp_scenario != verify_failure ]] || { printf 'Fixture verification failure.\n' >&2; return 1; }
                    if [[ -e $ntp_directory/$unit.stopped || $ntp_scenario == absent ||
                          $ntp_scenario == mixed && $unit == ntpdate.timer ]]; then
                        if [[ $ntp_scenario == still_active ]]; then printf 'ActiveState=active\n'; else printf 'ActiveState=inactive\n'; fi
                    else
                        printf 'ActiveState=active\n'
                    fi
                    if [[ -e $ntp_directory/$unit.masked ]]; then
                        if [[ $ntp_scenario == runtime_only ]]; then printf 'UnitFileState=masked-runtime\n'; else printf 'UnitFileState=masked\n'; fi
                    else
                        printf 'UnitFileState=enabled\n'
                    fi
                fi
                return
            fi
            if [[ $operation == disable ]]; then
                if [[ $ntp_scenario == alias* ]]; then
                    if [[ $1 != --now && ! -e $ntp_directory/chrony.service.stopped ]]; then
                        printf 'Fixture canonical Chrony unit was not stopped before disablement.\n' >&2
                        return 1
                    fi
                    : > "$ntp_directory/alias-removed"
                fi
                if [[ $1 == --now ]]; then shift; fi
            fi
            for unit in "$@"; do
                [[ " ${ntp_units[*]} " == *" $unit "* ]] || return 1
                if [[ $ntp_scenario == alias* && $unit == chronyd.service &&
                      -e $ntp_directory/alias-removed && $operation != mask &&
                      ! -e $ntp_directory/$unit.masked ]]; then
                    printf 'Fixture alias chronyd.service no longer exists.\n' >&2
                    return 1
                fi
                case $operation in
                    disable|stop)
                        [[ $ntp_scenario != "${operation}_failure" ]] || { printf 'Fixture %s failure.\n' "$operation" >&2; return 1; }
                        : > "$ntp_directory/$unit.stopped"
                        if [[ $ntp_scenario == alias* && $unit == chrony.service ]]; then
                            : > "$ntp_directory/chronyd.service.stopped"
                        fi ;;
                    mask)
                        [[ $ntp_scenario != mask_failure ]] || { printf 'Fixture mask failure.\n' >&2; return 1; }
                        : > "$ntp_directory/$unit.masked" ;;
                    *) return 1 ;;
                esac
            done
        }
        pgrep() {
            printf '%s\n' "$*" >> "$ntp_directory/processes"
            [[ $1 == -x ]] || return 2
            if [[ $ntp_scenario == unmanaged && $2 == systemd-timesyn ]]; then return 0; fi
            if [[ $ntp_scenario == process_failure ]]; then return 2; fi
            return 1
        }
        if configure_ntp > "$ntp_directory/stdout" 2> "$ntp_directory/stderr"; then
            case $ntp_scenario in success|repeat|absent|masked|runtime_mask|mixed|alias|alias_repeat) ;; *) exit 1 ;; esac
            if [[ $ntp_scenario == repeat || $ntp_scenario == alias_repeat ]]; then configure_ntp || exit 1; fi
            if [[ $ntp_scenario == alias* ]]; then
                ! grep -Eq '^disable.*chronyd.service' "$ntp_directory/commands"
                [[ $(grep -m1 '^stop ' "$ntp_directory/commands") != *chronyd.service* ]]
                [[ $(grep -c '^disable ' "$ntp_directory/commands") == 1 ]]
                [[ $(grep '^disable ' "$ntp_directory/commands" | grep -oF 'chrony.service' | wc -l) == 1 ]]
            fi
            for ntp_unit in "${ntp_units[@]}"; do
                [[ -e $ntp_directory/$ntp_unit.masked ]]
            done
            grep -Fxq "mask ${ntp_units[*]}" "$ntp_directory/commands"
            if [[ $ntp_scenario == absent ]]; then
                ! grep -Eq '^(disable|stop) ' "$ntp_directory/commands"
            elif [[ $ntp_scenario == masked || $ntp_scenario == runtime_mask ]]; then
                for ntp_unit in "${ntp_units[@]}"; do
                    grep -Fxq "stop $ntp_unit" "$ntp_directory/commands"
                done
            fi
            for ntp_process in systemd-timesyn chronyd ntpd ntpsec openntpd ntpdate ntpdate-debian sntp ntpdig; do
                grep -Fxq -- "-x $ntp_process" "$ntp_directory/processes"
            done
        else
            case $ntp_scenario in success|repeat|absent|masked|runtime_mask|mixed|alias|alias_repeat) cat "$ntp_directory/stderr" >&2; exit 1 ;; esac
            [[ -s $ntp_directory/stderr ]]
            if [[ $ntp_scenario == inspect_failure || $ntp_scenario == unknown_state ||
                  $ntp_scenario == id_failure || $ntp_scenario == empty_id ]]; then
                ! grep -Eq '^(disable|stop|mask) ' "$ntp_directory/commands"
            fi
            if [[ $ntp_scenario == unmanaged ]]; then
                grep -Fq 'Competing NTP process systemd-timesyn is still running' "$ntp_directory/stderr"
            elif [[ $ntp_scenario == process_failure ]]; then
                grep -Fq 'pgrep exit 2' "$ntp_directory/stderr"
            fi
        fi
    )
done
printf 'NTP canonical aliases, stop/disable/persistent masks, absent units, repeats, runtime masks, residual clients and failure tests passed (mocked systemd/processes).\n'

for motd_scenario in success repeat absent masked inspect_failure stop_failure mask_failure verify_failure active \
    unsafe_parent pam_directory_symlink pam_symlink pam_failure remove_failure; do
    motd_directory="$temporary/motd-$motd_scenario"
    mkdir -p "$motd_directory/root"/{etc/{pam.d,default,update-motd.d,motd.d,cron.daily},run/motd.d,var/cache,usr/{lib,share}/motd.d}
    motd_root="$motd_directory/root"
    motd_units='motd.service motd-news.service motd-news.timer update-motd.service update-motd.timer'
    motd_files=(
        etc/motd etc/motd.dynamic etc/motd.d/banner etc/update-motd.d/00-header
        etc/default/motd-news run/motd run/motd.dynamic run/motd.d/banner
        var/cache/motd-news usr/lib/motd.d/banner usr/share/motd.d/banner etc/cron.daily/update-motd
    )
    for motd_file in "${motd_files[@]}"; do
        printf 'MOTD fixture\n' > "$motd_root/$motd_file"
    done
    printf 'keep unrelated content\n' > "$motd_root/etc/issue"
    printf 'external content\n' > "$motd_directory/external"
    rm "$motd_root/etc/motd"
    ln -s "$motd_directory/external" "$motd_root/etc/motd"
    printf '%s\n' \
        '# session optional pam_motd.so' \
        '  # session optional pam_motd.so' \
        'session required pam_unix.so' \
        'session optional pam_motd.so motd=/run/motd.dynamic' \
        'session optional /usr/lib/security/pam_motd.so noupdate' \
        'session optional pam_motd.so-other' > "$motd_root/etc/pam.d/sshd"
    chmod 0640 "$motd_root/etc/pam.d/sshd"
    printf 'session required pam_unix.so\n' > "$motd_root/etc/pam.d/login"
    if [[ $motd_scenario == unsafe_parent ]]; then
        mv "$motd_root/etc/default" "$motd_directory/default"
        ln -s "$motd_directory/default" "$motd_root/etc/default"
    elif [[ $motd_scenario == pam_directory_symlink ]]; then
        mv "$motd_root/etc/pam.d" "$motd_directory/pam.d"
        ln -s "$motd_directory/pam.d" "$motd_root/etc/pam.d"
    elif [[ $motd_scenario == pam_symlink ]]; then
        ln -s "$motd_directory/external" "$motd_root/etc/pam.d/unsafe"
    fi
    if (
        systemctl() {
            printf '%s\n' "$*" >> "$motd_directory/commands"
            case $1 in
                show)
                    case $3 in
                        --property)
                            case $4 in
                                Id) printf '%s\n' "$2" ;;
                                LoadState)
                                    [[ $motd_scenario != inspect_failure ]] || { printf 'Fixture inspection failure.\n' >&2; return 1; }
                                    case $motd_scenario in
                                        absent) printf 'not-found\n' ;;
                                        masked) printf 'masked\n' ;;
                                        *) printf 'loaded\n' ;;
                                    esac ;;
                                ActiveState)
                                    printf 'UnitFileState=masked\n'
                                    if [[ $motd_scenario == active ]]; then
                                        printf 'ActiveState=active\n'
                                    else
                                        printf 'ActiveState=inactive\n'
                                    fi ;;
                                UnitFileState)
                                    if [[ $motd_scenario == verify_failure ]]; then
                                        printf 'enabled\n'
                                    else
                                        printf 'masked\n'
                                    fi ;;
                                *) return 1 ;;
                            esac ;;
                        *) return 1 ;;
                    esac ;;
                disable|stop)
                    [[ $motd_scenario != stop_failure ]] || { printf 'Fixture stop failure.\n' >&2; return 1; } ;;
                mask)
                    [[ $motd_scenario != mask_failure ]] || { printf 'Fixture mask failure.\n' >&2; return 1; } ;;
                *) return 1 ;;
            esac
        }
        awk() {
            [[ $motd_scenario != pam_failure ]] || { printf 'Fixture PAM write failure.\n' >&2; return 1; }
            command awk "$@"
        }
        rm() {
            [[ $motd_scenario != remove_failure || ${*: -1} != "$motd_root/etc/motd" ]] || {
                printf 'Fixture removal failure.\n' >&2
                return 1
            }
            command rm "$@"
        }
        configure_motd "$motd_root" || exit 1
        if [[ $motd_scenario == repeat ]]; then configure_motd "$motd_root" || exit 1; fi
    ) > "$motd_directory/stdout" 2> "$motd_directory/stderr"; then
        [[ $motd_scenario == success || $motd_scenario == repeat ||
           $motd_scenario == absent || $motd_scenario == masked ]] || exit 1
        for motd_file in "${motd_files[@]}"; do
            [[ ! -e $motd_root/$motd_file && ! -L $motd_root/$motd_file ]]
        done
        for motd_file in etc/motd.d etc/update-motd.d run/motd.d usr/lib/motd.d usr/share/motd.d; do
            [[ ! -e $motd_root/$motd_file ]]
        done
        [[ $(stat -c %a "$motd_root/etc/pam.d/sshd") == 640 ]]
        [[ $(< "$motd_root/etc/pam.d/sshd") == $'# session optional pam_motd.so\n  # session optional pam_motd.so\nsession required pam_unix.so\nsession optional pam_motd.so-other' ]]
        grep -Fxq "mask $motd_units" "$motd_directory/commands"
        if [[ $motd_scenario == absent ]]; then
            ! grep -Eq '^(disable|stop) ' "$motd_directory/commands"
        elif [[ $motd_scenario == masked ]]; then
            for motd_unit in $motd_units; do
                grep -Fxq "stop $motd_unit" "$motd_directory/commands"
            done
        else
            grep -Fxq "disable $motd_units" "$motd_directory/commands"
        fi
    else
        [[ $motd_scenario != success && $motd_scenario != repeat &&
           $motd_scenario != absent && $motd_scenario != masked ]] || {
            cat "$motd_directory/stderr" >&2
            exit 1
        }
        [[ -s $motd_directory/stderr ]] || {
            printf 'MOTD failure lacked diagnostics: %s\n' "$motd_scenario" >&2
            exit 1
        }
        [[ -L $motd_root/etc/motd ]]
        if [[ $motd_scenario == unsafe_parent || $motd_scenario == pam_directory_symlink ]]; then
            [[ ! -e $motd_directory/commands ]]
        fi
    fi
    [[ $(< "$motd_directory/external") == 'external content' ]]
    [[ $(< "$motd_root/etc/issue") == 'keep unrelated content' ]]
    [[ $(< "$motd_root/etc/pam.d/login") == 'session required pam_unix.so' ]]
    [[ -z $(find "$motd_root/etc/pam.d" -name '*.motd.*' -print) ]]
done
printf 'MOTD service masks, login suppression, file/generator removal, repeat cleanup, symlink safety and failure tests passed (mocked systemd).\n'

(
    export TMPDIR="$temporary/output-logs"
    mkdir "$TMPDIR"
    noisy_success() { printf 'routine stdout\n'; printf 'routine stderr\n' >&2; }
    installer_step 'Installing a fixture' noisy_success > "$temporary/step.stdout" 2> "$temporary/step.stderr"
    [[ ! -s $temporary/step.stdout ]]
    [[ $(< "$temporary/step.stderr") == '[..] Installing a fixture' ]]
    [[ -z $(find "$TMPDIR" -type f -print) ]]
    warning_success() { noisy_success; installer_message warning 'Reboot may be deferred.'; }
    installer_step 'Warning fixture' warning_success > "$temporary/step.stdout" 2> "$temporary/step.stderr"
    [[ ! -s $temporary/step.stdout ]]
    [[ $(< "$temporary/step.stderr") == $'[..] Warning fixture\n[WARN] Reboot may be deferred.' ]]
    [[ -z $(find "$TMPDIR" -type f -print) ]]
    noisy_failure() { printf 'failure stdout\n'; printf 'failure stderr\n' >&2; return 23; }
    if installer_step 'Failing fixture' noisy_failure > "$temporary/step.stdout" 2> "$temporary/step.stderr"; then
        printf 'Failed step returned success.\n' >&2
        exit 1
    else
        [[ $? -eq 23 ]]
    fi
    [[ ! -s $temporary/step.stdout ]]
    [[ $(< "$temporary/step.stderr") == $'[..] Failing fixture\n[FAIL] Failing fixture (exit 23)\nfailure stdout\nfailure stderr' ]]
    [[ -z $(find "$TMPDIR" -type f -print) ]]
    if installer_step 'Interrupted fixture' bash -c 'printf "interrupted output\n"; kill -TERM "$$"' > "$temporary/step.stdout" 2> "$temporary/step.stderr"; then
        exit 1
    else
        [[ $? -eq 143 ]]
    fi
    grep -Fq '[FAIL] Interrupted fixture (exit 143)' "$temporary/step.stderr"
    grep -Fxq 'interrupted output' "$temporary/step.stderr"
    [[ -z $(find "$TMPDIR" -type f -print) ]]
    TMPDIR="$temporary/missing-directory"
    if installer_step 'Unavailable log' noisy_success > "$temporary/step.stdout" 2> "$temporary/step.stderr"; then exit 1; fi
    grep -Fq '[FAIL] Cannot create a temporary command log.' "$temporary/step.stderr"
    ! grep -Fq 'routine' "$temporary/step.stderr"
)
python3 - <<'PY'
import errno
import os
import pty
import subprocess

command = ["bash", "-c", 'source ./install.sh; for level in step success warning error; do installer_message "$level" "A short message"; done']
for term, no_color, terminal in [
    ("xterm-256color", None, True),
    ("xterm-256color", "", True),
    ("xterm-256color", "1", True),
    ("dumb", None, True),
    ("xterm-256color", None, False),
]:
    environment = dict(os.environ, TERM=term)
    environment.pop("NO_COLOR", None)
    if no_color is not None:
        environment["NO_COLOR"] = no_color
    if terminal:
        master, slave = pty.openpty()
        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=slave, env=environment)
            os.close(slave)
            output = b""
            while True:
                try:
                    chunk = os.read(master, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                output += chunk
            stdout, _ = process.communicate(timeout=10)
            assert process.returncode == 0
        finally:
            os.close(master)
    else:
        result = subprocess.run(command, capture_output=True, env=environment, check=True, timeout=10)
        stdout, output = result.stdout, result.stderr
    assert stdout == b""
    expected_color = terminal and term != "dumb" and not no_color
    for code in (b"36", b"32", b"33", b"31"):
        assert (b"\x1b[1;" + code + b"m" in output) == expected_color
    assert (b"\x1b[0m" in output) == expected_color
    assert len(output.splitlines()) == 4
    for label in (b"[..]", b"[OK]", b"[WARN]", b"[FAIL]"):
        assert label in output
PY
printf 'Installer output, exact failure status, diagnostics, log cleanup and terminal color tests passed.\n'

for fresh_scenario in clean unused_lock active_lock nonempty_lock private_mode directory_lock symlink_lock dangling_lock hardlink_lock saved_state empty_state environment state_symlink environment_symlink; do
    fresh_directory="$temporary/fresh-$fresh_scenario"
    mkdir "$fresh_directory"
    fresh_state="$fresh_directory/state.json"
    fresh_environment="$fresh_directory/appliance.env"
    fresh_lock="$fresh_state.lock"
    if [[ $fresh_scenario != clean ]]; then
        : > "$fresh_lock"
        chmod 0600 "$fresh_lock"
    fi
    case $fresh_scenario in
        active_lock) exec {fresh_fd}<>"$fresh_lock"; flock --exclusive "$fresh_fd" ;;
        nonempty_lock) printf 'foreign data\n' > "$fresh_lock" ;;
        private_mode) chmod 0644 "$fresh_lock" ;;
        directory_lock) rm "$fresh_lock"; mkdir "$fresh_lock" ;;
        symlink_lock) mv "$fresh_lock" "$fresh_directory/target"; ln -s target "$fresh_lock" ;;
        dangling_lock) rm "$fresh_lock"; ln -s missing "$fresh_lock" ;;
        hardlink_lock) ln "$fresh_lock" "$fresh_directory/other" ;;
        saved_state) printf 'saved configuration\n' > "$fresh_state" ;;
        empty_state) : > "$fresh_state" ;;
        environment) printf 'NETCONTROL_LISTEN=192.0.2.1:8080\n' > "$fresh_environment" ;;
        state_symlink) ln -s missing "$fresh_state" ;;
        environment_symlink) ln -s missing "$fresh_environment" ;;
    esac
    if [[ $fresh_scenario != clean ]]; then
        fresh_identity=$(stat -c '%d:%i:%s:%a:%h' -- "$fresh_lock")
    fi
    if check_fresh_installation "$fresh_state" "$fresh_environment"; then
        [[ $fresh_scenario == clean || $fresh_scenario == unused_lock ]] || exit 1
    else
        [[ $fresh_scenario != clean && $fresh_scenario != unused_lock ]] || exit 1
    fi
    if [[ $fresh_scenario != clean ]]; then
        [[ $(stat -c '%d:%i:%s:%a:%h' -- "$fresh_lock") == "$fresh_identity" ]]
    fi
    if [[ $fresh_scenario == active_lock ]]; then
        flock --unlock "$fresh_fd"
        exec {fresh_fd}>&-
        check_fresh_installation "$fresh_state" "$fresh_environment"
    fi
done
printf 'Fresh installation retry, active/unsafe lock refusal and saved-state protection tests passed.\n'

for conntrack_scenario in success repeat module_failure write_failure read_failure verify_failure checksum_failure persist_failure symlink_sysctl symlink_modules; do
    conntrack_directory="$temporary/conntrack-$conntrack_scenario"
    mkdir -p "$conntrack_directory/sysctl.d" "$conntrack_directory/modules-load.d"
    printf 'unrelated configuration\n' > "$conntrack_directory/sysctl.d/10-unrelated.conf"
    if [[ $conntrack_scenario == symlink_sysctl ]]; then
        ln -s 10-unrelated.conf "$conntrack_directory/sysctl.d/90-netcontrol-conntrack.conf"
        if [[ ! -L $conntrack_directory/sysctl.d/90-netcontrol-conntrack.conf ]]; then
            printf 'Skipped sysctl symlink refusal: filesystem did not create a symlink.\n'
            continue
        fi
    elif [[ $conntrack_scenario == symlink_modules ]]; then
        ln -s ../sysctl.d/10-unrelated.conf "$conntrack_directory/modules-load.d/netcontrol-conntrack.conf"
        if [[ ! -L $conntrack_directory/modules-load.d/netcontrol-conntrack.conf ]]; then
            printf 'Skipped modules symlink refusal: filesystem did not create a symlink.\n'
            continue
        fi
    fi
    if (
        modprobe() {
            printf 'modprobe %s\n' "$*" >> "$conntrack_directory/commands"
            [[ $* == nf_conntrack ]] || return 1
            [[ $conntrack_scenario != module_failure ]]
        }
        sysctl() {
            printf 'sysctl %s\n' "$*" >> "$conntrack_directory/commands"
            if [[ $1 == -w ]]; then
                [[ $* == '-w net.netfilter.nf_conntrack_acct=1 net.netfilter.nf_conntrack_checksum=1' ]] || return 1
                [[ $conntrack_scenario != write_failure ]]
            elif [[ $conntrack_scenario == verify_failure ||
                ( $conntrack_scenario == checksum_failure && $2 == net.netfilter.nf_conntrack_checksum ) ]]; then
                printf '0\n'
            else
                printf '1\n'
                [[ $conntrack_scenario != read_failure ]]
            fi
        }
        install() {
            [[ $conntrack_scenario != persist_failure ]] || return 1
            local -a arguments=()
            while [[ $# -gt 0 ]]; do
                case $1 in
                    -o|-g) shift 2 ;;
                    *) arguments+=("$1"); shift ;;
                esac
            done
            command install "${arguments[@]}"
        }
        configure_conntrack "$conntrack_directory/sysctl.d" "$conntrack_directory/modules-load.d" || exit 1
        if [[ $conntrack_scenario == repeat ]]; then
            configure_conntrack "$conntrack_directory/sysctl.d" "$conntrack_directory/modules-load.d" || exit 1
        fi
    ); then
        [[ $conntrack_scenario == success || $conntrack_scenario == repeat ]] || exit 1
        [[ $(< "$conntrack_directory/sysctl.d/90-netcontrol-conntrack.conf") == $'net.netfilter.nf_conntrack_acct = 1\nnet.netfilter.nf_conntrack_checksum = 1' ]]
        [[ $(< "$conntrack_directory/modules-load.d/netcontrol-conntrack.conf") == nf_conntrack ]]
        grep -q '^modprobe nf_conntrack$' "$conntrack_directory/commands"
        grep -q '^sysctl -w net.netfilter.nf_conntrack_acct=1 net.netfilter.nf_conntrack_checksum=1$' "$conntrack_directory/commands"
    else
        [[ $conntrack_scenario != success ]] || exit 1
        [[ ! -f $conntrack_directory/modules-load.d/netcontrol-conntrack.conf || -L $conntrack_directory/modules-load.d/netcontrol-conntrack.conf ]]
        if [[ $conntrack_scenario == symlink_* ]]; then
            [[ ! -e $conntrack_directory/commands ]]
        elif [[ $conntrack_scenario == module_failure ]]; then
            ! grep -q '^sysctl ' "$conntrack_directory/commands"
        fi
    fi
    [[ $(< "$conntrack_directory/sysctl.d/10-unrelated.conf") == 'unrelated configuration' ]]
done
printf 'Conntrack live settings, boot persistence and prerequisite-failure tests passed (mocked kernel commands).\n'

for diagnostics_scenario in success repeat module_failure persist_failure symlink_file; do
    diagnostics_directory="$temporary/link-diagnostics-$diagnostics_scenario"
    mkdir -p "$diagnostics_directory"
    printf 'unrelated\n' > "$diagnostics_directory/other.conf"
    if [[ $diagnostics_scenario == symlink_file ]]; then
        ln -s other.conf "$diagnostics_directory/netcontrol-link-diagnostics.conf"
    fi
    if (
        modprobe() {
            printf '%s\n' "$*" >> "$diagnostics_directory/commands"
            [[ $diagnostics_scenario != module_failure ]]
        }
        install() {
            [[ $diagnostics_scenario != persist_failure ]] || return 1
            local -a arguments=()
            while [[ $# -gt 0 ]]; do
                case $1 in
                    -o|-g) shift 2 ;;
                    *) arguments+=("$1"); shift ;;
                esac
            done
            command install "${arguments[@]}"
        }
        configure_link_diagnostics "$diagnostics_directory" || exit 1
        if [[ $diagnostics_scenario == repeat ]]; then
            configure_link_diagnostics "$diagnostics_directory" || exit 1
        fi
    ); then
        [[ $diagnostics_scenario == success || $diagnostics_scenario == repeat ]] || exit 1
        [[ $(< "$diagnostics_directory/netcontrol-link-diagnostics.conf") == $'af_packet\ninet_diag\ntcp_diag' ]]
        [[ $(head -n 3 "$diagnostics_directory/commands") == $'af_packet\ninet_diag\ntcp_diag' ]]
    else
        [[ $diagnostics_scenario != success && $diagnostics_scenario != repeat ]] || exit 1
        [[ ! -f $diagnostics_directory/netcontrol-link-diagnostics.conf ||
           -L $diagnostics_directory/netcontrol-link-diagnostics.conf ]] || exit 1
    fi
    [[ $(< "$diagnostics_directory/other.conf") == unrelated ]]
done
printf 'Native link diagnostics module setup and failure tests passed (mocked kernel commands).\n'

for deny_scenario in success repeat counter_in_core tables_failure nfnetlink_failure log_failure persist_failure symlink_file; do
    deny_directory="$temporary/deny-log-$deny_scenario"
    mkdir -p "$deny_directory"
    printf 'unrelated\n' > "$deny_directory/other.conf"
    if [[ $deny_scenario == symlink_file ]]; then
        ln -s other.conf "$deny_directory/netcontrol-deny-log.conf"
    else
        printf 'previous modules\n' > "$deny_directory/netcontrol-deny-log.conf"
    fi
    if (
        modprobe() {
            printf '%s\n' "$*" >> "$deny_directory/commands"
            [[ ( $deny_scenario != tables_failure || $1 != nf_tables ) &&
               ( $deny_scenario != nfnetlink_failure || $1 != nfnetlink_log ) &&
               ( $deny_scenario != log_failure || $1 != nft_log ) &&
               ( $deny_scenario != counter_in_core || $1 != nft_counter ) ]]
        }
        install() {
            [[ $deny_scenario != persist_failure ]] || return 1
            local -a arguments=()
            while [[ $# -gt 0 ]]; do
                case $1 in
                    -o|-g) shift 2 ;;
                    *) arguments+=("$1"); shift ;;
                esac
            done
            command install "${arguments[@]}"
        }
        configure_deny_logging "$deny_directory" || exit 1
        if [[ $deny_scenario == repeat ]]; then
            configure_deny_logging "$deny_directory" || exit 1
        fi
    ); then
        [[ $deny_scenario == success || $deny_scenario == repeat || $deny_scenario == counter_in_core ]] || exit 1
        [[ $(< "$deny_directory/netcontrol-deny-log.conf") == $'nf_tables\nnfnetlink_log\nnft_log' ]]
        deny_commands=$'nf_tables\nnfnetlink_log\nnft_log'
        if [[ $deny_scenario == repeat ]]; then
            deny_commands+=$'\nnf_tables\nnfnetlink_log\nnft_log'
        fi
        [[ $(< "$deny_directory/commands") == "$deny_commands" ]]
    else
        [[ $deny_scenario != success && $deny_scenario != repeat && $deny_scenario != counter_in_core ]] || exit 1
        [[ -L $deny_directory/netcontrol-deny-log.conf ||
           $(< "$deny_directory/netcontrol-deny-log.conf") == 'previous modules' ]] || exit 1
    fi
    [[ $(< "$deny_directory/other.conf") == unrelated ]]
done
printf 'Firewall telemetry provider, core counter support and prerequisite/publication failure tests passed (mocked kernel commands).\n'

for wait_scenario in success repeat absent masked inspect_failure disable_failure stop_failure mask_failure verify_failure still_active runtime_only; do
    (
        wait_directory="$temporary/network-wait-$wait_scenario"
        mkdir "$wait_directory"
        systemctl() {
            printf '%s\n' "$*" >> "$wait_directory/commands"
            [[ $2 == systemd-networkd-wait-online.service || ${3:-} == systemd-networkd-wait-online.service ]] || return 1
            case $1 in
                show)
                    if [[ ${4:-} == Id ]]; then
                        printf '%s\n' "$2"
                    elif [[ ${4:-} == LoadState ]]; then
                        case $wait_scenario in
                            inspect_failure) printf 'Fixture inspection failure.\n' >&2; return 1 ;;
                            absent) printf 'not-found\n'; return 4 ;;
                            masked|stop_failure) printf 'masked\n' ;;
                            *) printf 'loaded\n' ;;
                        esac
                    else
                        [[ $wait_scenario != verify_failure ]] || { printf 'Fixture verification failure.\n' >&2; return 1; }
                        if [[ $wait_scenario == still_active ]]; then printf 'ActiveState=active\n'; else printf 'ActiveState=inactive\n'; fi
                        if [[ $wait_scenario == runtime_only ]]; then printf 'UnitFileState=masked-runtime\n'; else printf 'UnitFileState=masked\n'; fi
                    fi ;;
                disable|stop|mask)
                    [[ $wait_scenario != "${1}_failure" ]] || { printf 'Fixture %s failure.\n' "$1" >&2; return 1; } ;;
                *) return 1 ;;
            esac
        }
        if configure_network_wait > "$wait_directory/stdout" 2> "$wait_directory/stderr"; then
            case $wait_scenario in success|repeat|absent|masked) ;; *) exit 1 ;; esac
            if [[ $wait_scenario == repeat ]]; then configure_network_wait || exit 1; fi
            grep -Fxq 'mask systemd-networkd-wait-online.service' "$wait_directory/commands"
            case $wait_scenario in
                absent) ! grep -Eq '^(disable|stop) ' "$wait_directory/commands" ;;
                masked) grep -Fxq 'stop systemd-networkd-wait-online.service' "$wait_directory/commands" ;;
                *) grep -Fxq 'disable systemd-networkd-wait-online.service' "$wait_directory/commands" ;;
            esac
        else
            case $wait_scenario in success|repeat|absent|masked) cat "$wait_directory/stderr" >&2; exit 1 ;; esac
            [[ -s $wait_directory/stderr ]]
        fi
    )
done
tr -d '\r' < packaging/native/netcontrold.service | grep -Fxq 'After=network.target'
! grep -Fq 'network-online.target' packaging/native/netcontrold.service
printf 'Networkd online-wait masks, failures, repeat setup and nonblocking packaged unit tests passed.\n'

for service_scenario in success repeat wait_failure directory_failure chmod_failure publish_failure symlink_file symlink_directory file_directory nonregular_target; do
    service_directory="$temporary/service-opt-ins-$service_scenario"
    mkdir -p "$service_directory/drop-ins"
    printf 'custom unit\n' > "$service_directory/unit"
    printf '[Service]\nEnvironment=CUSTOM_SETTING=preserved\n' > "$service_directory/drop-ins/99-custom.conf"
    service_target="$service_directory/drop-ins/50-netcontrol-appliance-services.conf"
    printf 'previous managed settings\n' > "$service_target"
    case $service_scenario in
        symlink_file)
            rm "$service_target"
            ln -s 99-custom.conf "$service_target" ;;
        symlink_directory)
            mv "$service_directory/drop-ins" "$service_directory/original"
            ln -s original "$service_directory/drop-ins" ;;
        file_directory)
            rm "$service_target"
            rm "$service_directory/drop-ins/99-custom.conf"
            rmdir "$service_directory/drop-ins"
            printf 'not a directory\n' > "$service_directory/drop-ins" ;;
        nonregular_target)
            rm "$service_target"
            mkdir "$service_target" ;;
    esac
    if (
        configure_network_wait() { [[ $service_scenario != wait_failure ]]; }
        install() {
            [[ $service_scenario != directory_failure ]] || return 1
            local -a arguments=()
            while [[ $# -gt 0 ]]; do
                case $1 in
                    -o|-g) shift 2 ;;
                    *) arguments+=("$1"); shift ;;
                esac
            done
            command install "${arguments[@]}"
        }
        chmod() { [[ $service_scenario != chmod_failure ]] && command chmod "$@"; }
        mv() { [[ $service_scenario != publish_failure ]] && command mv "$@"; }
        configure_appliance_services "$service_directory/drop-ins" || exit 1
        if [[ $service_scenario == repeat ]]; then
            configure_appliance_services "$service_directory/drop-ins" || exit 1
        fi
    ); then
        [[ $service_scenario == success || $service_scenario == repeat ]] || exit 1
        [[ $(< "$service_target") == $'[Unit]\nRequires=netcontrol-syslog.socket\nAfter=netcontrol-syslog.socket systemd-journald.service\nStartLimitIntervalSec=0\n\n[Service]\nType=notify\nNotifyAccess=main\nWatchdogSec=60s\nWatchdogSignal=SIGKILL\nTimeoutStartSec=180s\nRestart=on-failure\nRestartSec=5s\nLimitCORE=0\nSockets=netcontrol-syslog.socket\nSyslogIdentifier=netcontrold\nEnvironment=NETCONTROL_ALLOW_HOST_SERVICES=true\nEnvironment=NETCONTROL_GATEWAY_MONITORING=true\nEnvironment=NETCONTROL_SSH_LISTEN=127.0.0.1:2222\nEnvironment=NETCONTROL_UPGRADE_CONFIG=/etc/netcontrol/updates.json' ]]
    else
        [[ $service_scenario != success && $service_scenario != repeat ]] || exit 1
        if [[ $service_scenario == *_failure ]]; then
            [[ $(< "$service_target") == 'previous managed settings' ]]
        fi
    fi
    [[ $(< "$service_directory/unit") == 'custom unit' ]]
    if [[ $service_scenario != file_directory ]]; then
        [[ $(< "$service_directory/drop-ins/99-custom.conf") == $'[Service]\nEnvironment=CUSTOM_SETTING=preserved' ]]
        [[ -z $(find "$service_directory/drop-ins" -name '.appliance-services.*' -print) ]]
    fi
done
printf 'Appliance service opt-ins, repeat setup, custom-setting preservation and publication failure tests passed.\n'

for logging_setup in success repeat symlink_file symlink_directory publish_failure; do
    logging_root="$temporary/logging-setup-$logging_setup"
    mkdir -p "$logging_root/systemd/system" "$logging_root/systemd/journald.conf.d"
    printf 'operator config\n' > "$logging_root/systemd/journald.conf.d/99-operator.conf"
    case $logging_setup in
        symlink_file) ln -s 99-operator.conf "$logging_root/systemd/journald.conf.d/90-netcontrol-syslog.conf" ;;
        symlink_directory)
            mv "$logging_root/systemd/journald.conf.d" "$logging_root/original"
            ln -s ../original "$logging_root/systemd/journald.conf.d" ;;
    esac
    if (
        # Ownership options need root; CI runs these tests unprivileged.
        install() {
            local -a arguments=()
            while [[ $# -gt 0 ]]; do
                case $1 in
                    -o|-g) shift 2 ;;
                    *) arguments+=("$1"); shift ;;
                esac
            done
            command install "${arguments[@]}"
        }
        mv() { [[ $logging_setup != publish_failure ]] && command mv "$@"; }
        configure_logging_units "$logging_root" || exit 1
        if [[ $logging_setup == repeat ]]; then configure_logging_units "$logging_root" || exit 1; fi
    ); then
        [[ $logging_setup == success || $logging_setup == repeat ]] || exit 1
        [[ $(< "$logging_root/systemd/journald.conf.d/90-netcontrol-syslog.conf") == $'[Journal]\nForwardToSyslog=yes\nMaxLevelSyslog=debug\nReadKMsg=yes\nStorage=persistent\nSystemMaxUse=128M\nSystemKeepFree=256M\nRuntimeMaxUse=32M\nMaxRetentionSec=7day' ]]
        for directive in PartOf=netcontrold.service ListenDatagram=/run/systemd/journal/syslog SocketMode=0600 Service=netcontrold.service FileDescriptorName=netcontrol-syslog RemoveOnStop=yes; do
            grep -Fxq "$directive" "$logging_root/systemd/system/netcontrol-syslog.socket"
        done
    else
        [[ $logging_setup != success && $logging_setup != repeat ]] || exit 1
    fi
    [[ $(< "$logging_root/systemd/journald.conf.d/99-operator.conf") == 'operator config' ]]
    [[ -z $(find "$logging_root" -name '.netcontrol-logging.*' -print) ]]
done
printf 'Managed journald forwarding and socket-unit persistence, idempotency and safe publication tests passed.\n'

for logging_scenario in stopped repeat missing query_failure mask_failure active_failure still_active unknown_state masked_alias error_enabled input_failure restart_failure flush_failure regular symlink; do
    logging_directory="$temporary/logging-$logging_scenario"
    mkdir "$logging_directory"
    printf 'preserve\n' > "$logging_directory/operator"
    if [[ $logging_scenario == regular ]]; then
        printf 'not a socket\n' > "$logging_directory/log"
    elif [[ $logging_scenario == symlink ]]; then
        ln -s operator "$logging_directory/log"
    fi
    if (
        systemctl() {
            printf '%s\n' "$*" >> "$logging_directory/commands"
            case $1 in
                show)
                    if [[ $* == *LoadState* ]]; then
                        case $logging_scenario in
                            missing) printf 'not-found\n'; return 4 ;;
                            query_failure) return 1 ;;
                            unknown_state) printf 'error\n' ;;
                            masked_alias) [[ $2 == syslog.service ]] && printf 'error\n' || printf 'loaded\n' ;;
                            error_enabled) printf 'error\n' ;;
                            repeat) printf 'masked\n' ;;
                            *) printf 'loaded\n' ;;
                        esac
                    else
                        case $logging_scenario in
                            active_failure) return 1 ;;
                            still_active) printf 'active\n' ;;
                            *) printf 'inactive\n' ;;
                        esac
                    fi ;;
                mask) [[ $logging_scenario != mask_failure ]] ;;
                is-enabled) [[ $logging_scenario == masked_alias ]] && printf 'masked\n' || { [[ $logging_scenario == error_enabled ]] && printf 'enabled\n'; return 1; } ;;
                start) [[ $* == 'start systemd-journald-dev-log.socket' && $logging_scenario != input_failure ]] ;;
                restart) [[ $* == 'restart systemd-journald.service' && $logging_scenario != restart_failure ]] ;;
                *) return 1 ;;
            esac
        }
        journalctl() {
            printf 'journalctl %s\n' "$*" >> "$logging_directory/commands"
            [[ $* == --flush && $logging_scenario != flush_failure ]]
        }
        configure_host_logging "$logging_directory/log" "$logging_directory/unix"
    ); then
        case $logging_scenario in stopped|repeat|missing|masked_alias) ;; *) exit 1 ;; esac
        grep -Fxq 'start systemd-journald-dev-log.socket' "$logging_directory/commands"
        grep -Fxq 'restart systemd-journald.service' "$logging_directory/commands"
        grep -Fxq 'journalctl --flush' "$logging_directory/commands"
    else
        case $logging_scenario in stopped|repeat|missing|masked_alias) exit 1 ;; esac
    fi
    ! grep -Eq '^(mask|stop).*systemd-journald' "$logging_directory/commands"
    [[ $(< "$logging_directory/operator") == preserve ]]
    if [[ $logging_scenario == regular || $logging_scenario == symlink ]]; then
        [[ -e $logging_directory/log ]]
        ! grep -q '^restart ' "$logging_directory/commands"
    fi
    if [[ $logging_scenario == masked_alias ]]; then
        grep -Fxq 'mask --now rsyslog.service' "$logging_directory/commands"
        ! grep -Fxq 'mask --now syslog.service' "$logging_directory/commands"
    fi
    if [[ $logging_scenario == stopped || $logging_scenario == repeat ]]; then
        for logging_unit in rsyslog.service syslog-ng.service syslog.service syslogd.service busybox-syslogd.service syslog.socket; do
            grep -Fxq "mask --now $logging_unit" "$logging_directory/commands"
        done
    fi
done
printf 'Competing receiver masking, journald input preservation/restart and failure tests passed (mocked systemd).\n'

ports_fixture="$temporary/ports"
mkdir -p "$ports_fixture"
for port_fixture_name in eno10 eno2 eno1 wlan0 lo tun0; do
    mkdir -p "$ports_fixture/$port_fixture_name"
    printf '1\n' > "$ports_fixture/$port_fixture_name/type"
done
for port_fixture_name in eno10 eno2 eno1 wlan0; do mkdir "$ports_fixture/$port_fixture_name/device"; done
mkdir "$ports_fixture/wlan0/wireless"
[[ $(select_appliance_ports '' '' "$ports_fixture") == 'eno1 eno2' ]]
[[ $(select_appliance_ports eno10 eno1 "$ports_fixture") == 'eno10 eno1' ]]
for port_fixture_pair in 'eno1 eno1' 'eno1 missing' 'wlan0 eno1' 'eno1'; do
    read -r fixture_wan fixture_lan <<< "$port_fixture_pair"
    if select_appliance_ports "$fixture_wan" "$fixture_lan" "$ports_fixture"; then exit 1; fi
done
for address in 10.4.50.1/24 172.16.0.1/12 192.168.0.1/16 10.0.0.1/30; do
    valid_lan_address "$address"
done
for address in 10.4.50.0/24 10.4.50.255/24 192.168.0.1/15 172.16.0.1/11 172.32.0.1/24 8.8.8.8/24 999.1.1.1/24 10.0.0.1/31 010.0.0.1/24 10.0.0.1/08 '10.0.0.1/24 extra'; do
    if valid_lan_address "$address"; then printf 'Invalid LAN address accepted: %s\n' "$address" >&2; exit 1; fi
done
printf 'Factory-reset port and LAN address validation tests passed.\n'
mkdir "$ports_fixture/vlan50" "$ports_fixture/wanvlan" "$ports_fixture/stacked"
printf '1\n' > "$ports_fixture/vlan50/type"
printf '1\n' > "$ports_fixture/wanvlan/type"
printf '1\n' > "$ports_fixture/stacked/type"
vlan_fixture="$temporary/vlans"
printf 'VLAN Dev name | VLAN ID | Interface\nvlan50 | 50 | eno2\nwanvlan | 20 | eno1\nstacked | 51 | vlan50\n' > "$vlan_fixture"
[[ $(lan_vlan_details vlan50 "$vlan_fixture") == 'eno2 50' ]]
[[ $(select_appliance_ports eno1 vlan50 "$ports_fixture" "$vlan_fixture") == 'eno1 vlan50' ]]
if select_appliance_ports eno1 wanvlan "$ports_fixture" "$vlan_fixture"; then exit 1; fi
if select_appliance_ports eno1 stacked "$ports_fixture" "$vlan_fixture"; then exit 1; fi
printf 'invalid | 4095 | eno2\n' >> "$vlan_fixture"
if lan_vlan_details invalid "$vlan_fixture"; then exit 1; fi
printf 'vlan50 | 50 | eno2\n' >> "$vlan_fixture"
if lan_vlan_details vlan50 "$vlan_fixture"; then exit 1; fi
printf 'Existing VLAN LAN selection and unsafe topology refusal tests passed.\n'
mkdir "$temporary/one-port"
mv "$ports_fixture/eno1" "$temporary/one-port/"
if select_appliance_ports '' '' "$temporary/one-port"; then exit 1; fi
printf 'Automatic Ethernet port selection and override validation passed.\n'

for download_scenario in resume metadata_restart no_range range_416 unavailable exhausted not_found certificate oversized; do
    (
        download_directory="$temporary/download-$download_scenario"
        mkdir "$download_directory"
        download_resume=true
        if [[ $download_scenario == metadata_restart ]]; then download_resume=false; fi
        curl() {
            local output='' resume=false
            [[ $* == *'--connect-timeout 30 --max-time 3600 --speed-limit 1 --speed-time 300'* ]] || return 1
            [[ $* != *--silent* && $* != *--no-progress-meter* ]] || return 1
            printf 'Fixture transfer progress: 50%% received, 1 KiB/s, ETA 5s\n' >&2
            while [[ $# -gt 1 ]]; do
                case $1 in
                    --output) output=$2; shift 2 ;;
                    --continue-at) [[ $2 == - ]] || return 1; resume=true; shift 2 ;;
                    *) shift ;;
                esac
            done
            [[ $resume == "$download_resume" ]] || return 1
            printf 'attempt\n' >> "$download_directory/attempts"
            local attempt
            attempt=$(wc -l < "$download_directory/attempts")
            case $download_scenario in
                not_found) printf '404'; return 22 ;;
                certificate) return 60 ;;
                exhausted) printf 'part' >> "$output"; return 28 ;;
                oversized) printf '12345678901234567' > "$output"; return 0 ;;
                unavailable)
                    if [[ $attempt -eq 1 ]]; then printf '503'; return 22; fi ;;
                resume|metadata_restart|no_range|range_416)
                    if [[ $attempt -eq 1 ]]; then
                        printf 'part' > "$output"
                        return 28
                    fi
                    if [[ $download_scenario == resume ]]; then
                        [[ $(< "$output") == part ]] || return 1
                    elif [[ ( $download_scenario == no_range || $download_scenario == range_416 ) && $attempt -eq 2 ]]; then
                        [[ $(< "$output") == part ]] || return 1
                        if [[ $download_scenario == range_416 ]]; then printf '416'; return 22; fi
                        return 33
                    else
                        [[ ! -s $output ]] || return 1
                    fi ;;
            esac
            if [[ $download_scenario == resume ]]; then printf 'complete' >> "$output"
            else printf 'complete' > "$output"; fi
            printf '200'
        }
        sleep() {
            [[ $1 == 5 ]] || return 1
            printf 'wait\n' >> "$download_directory/waits"
        }
        if release_download https://example.invalid/release "$download_directory/output" 16 "$download_resume" \
            > "$download_directory/stdout" 2> "$download_directory/stderr"; then
            case $download_scenario in
                resume) [[ $(< "$download_directory/output") == partcomplete ]] ;;
                metadata_restart|no_range|range_416|unavailable) [[ $(< "$download_directory/output") == complete ]] ;;
                *) printf 'Unexpected download success: %s\n' "$download_scenario" >&2; exit 1 ;;
            esac
        else
            case $download_scenario in
                exhausted|not_found|certificate|oversized) ;;
                *) cat "$download_directory/stderr" >&2; exit 1 ;;
            esac
            [[ ! -e $download_directory/output ]]
            grep -Fq 'Release download failed after' "$download_directory/stderr"
        fi
        case $download_scenario in
            exhausted) expected_attempts=5 ;;
            no_range|range_416) expected_attempts=3 ;;
            not_found|certificate|oversized) expected_attempts=1 ;;
            *) expected_attempts=2 ;;
        esac
        [[ $(wc -l < "$download_directory/attempts") -eq $expected_attempts ]]
        if [[ $expected_attempts -gt 1 ]]; then
            [[ $(wc -l < "$download_directory/waits") -eq $((expected_attempts - 1)) ]]
        else
            [[ ! -e $download_directory/waits ]]
        fi
        [[ ! -e $download_directory/output.part && ! -s $download_directory/stdout ]]
        grep -Fq 'Fixture transfer progress: 50% received, 1 KiB/s, ETA 5s' "$download_directory/stderr"
        grep -Fq "Downloading release (attempt $expected_attempts/5)." "$download_directory/stderr"
    )
done
printf 'Release download progress on stderr, resume, fresh metadata retries, range fallback, retry limits and permanent failure tests passed.\n'

curl() {
    local url=${!#} output='' limit=''
    local release_version=${release_version:-2026.11.05.2}
    [[ $* == *"--proto =https --proto-redir =https --tlsv1.2 --fail --location"* ]] || return 1
    while [[ $# -gt 1 ]]; do
        case $1 in
            --output) output=$2; shift 2 ;;
            --max-filesize) limit=$2; shift 2 ;;
            *) shift ;;
        esac
    done
    printf '%s\n' "$url" >> "$fixture/downloads"
    case $url in
        https://api.github.com/repos/mayberryjp/firewall_backend/releases/latest)
            [[ $limit == 1048576 && $scenario != api_failure && $scenario != no_release ]] || return 1
            cp "$fixture/release.json" "$output" ;;
        https://github.com/mayberryjp/firewall_backend/releases/download/v"$release_version"/netcontrol-ubuntu-amd64.json)
            [[ $limit == 4096 && $scenario != missing_manifest ]] || return 1
            cp "$fixture/manifest.json" "$output" ;;
        https://github.com/mayberryjp/firewall_backend/releases/download/v"$release_version"/netcontrold-ubuntu-amd64)
            [[ $limit == 268435456 && $scenario != missing_binary ]] || return 1
            cp "$fixture/binary" "$output"
            if [[ $scenario == tampered_binary ]]; then printf x >> "$output"; fi ;;
        https://raw.githubusercontent.com/mayberryjp/firewall_backend/v"$release_version"/packaging/native/netcontrold.service)
            [[ $limit == 65536 && $scenario != missing_unit ]] || return 1
            if [[ $scenario == empty_unit ]]; then : > "$output"
            else cp packaging/native/netcontrold.service "$output"; fi ;;
        *) printf 'Unexpected release URL: %s\n' "$url" >&2; return 1 ;;
    esac
}

for scenario in valid api_failure no_release draft prerelease bad_tag invalid_date oversized_iteration \
    missing_asset duplicate_asset foreign_url malformed_metadata missing_manifest missing_binary \
    malformed_manifest duplicate_field unknown_field schema_bool wrong_schema wrong_version wrong_target \
    size_bool short_binary oversized_binary wrong_size bad_digest digest_mismatch tampered_binary \
    wrong_elf wrong_arch oversized_manifest missing_unit empty_unit; do
    fixture="$temporary/release-$scenario"
    mkdir "$fixture"
    python3 - "$fixture" "$scenario" <<'PY'
import hashlib
import json
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
scenario = sys.argv[2]
binary = bytearray(64)
binary[:6] = b"\x7fELF\x02\x01"
binary[18:20] = b"\x3e\x00"
if scenario == "wrong_elf":
    binary[0] = 0
if scenario == "wrong_arch":
    binary[18] = 183
manifest = {"schema": 1, "version": "2026.11.05.2", "target": "ubuntu-amd64-systemd",
            "size": len(binary), "sha256": hashlib.sha256(binary).hexdigest()}
invalid = {
    "unknown_field": ("extra", True), "schema_bool": ("schema", True),
    "wrong_schema": ("schema", 2), "wrong_version": ("version", "2026.11.05.1"),
    "wrong_target": ("target", "other"), "size_bool": ("size", True),
    "short_binary": ("size", 63), "oversized_binary": ("size", 268435457),
    "wrong_size": ("size", 65), "bad_digest": ("sha256", "Z" * 64),
    "digest_mismatch": ("sha256", "0" * 64),
}
if scenario in invalid:
    key, value = invalid[scenario]
    manifest[key] = value
manifest_text = json.dumps(manifest)
if scenario == "duplicate_field":
    manifest_text = '{"schema":1,' + manifest_text[1:]
elif scenario == "malformed_manifest":
    manifest_text = "{"
elif scenario == "oversized_manifest":
    manifest_text += " " * 4096
base = "https://github.com/mayberryjp/firewall_backend/releases/download/v2026.11.05.2/"
release = {"tag_name": "v2026.11.05.2", "draft": False, "prerelease": False,
           "assets": [{"name": name, "browser_download_url": base + name}
                      for name in ("netcontrol-ubuntu-amd64.json", "netcontrold-ubuntu-amd64")]}
if scenario in ("draft", "prerelease"):
    release[scenario] = True
elif scenario == "bad_tag":
    release["tag_name"] = "../bad"
elif scenario == "invalid_date":
    release["tag_name"] = "v2026.02.30.1"
elif scenario == "oversized_iteration":
    release["tag_name"] = "v2026.11.05.4294967296"
elif scenario == "missing_asset":
    release["assets"].pop()
elif scenario == "duplicate_asset":
    release["assets"].append(release["assets"][0])
elif scenario == "foreign_url":
    release["assets"][0]["browser_download_url"] = "https://example.invalid/asset"
(directory / "release.json").write_text("{" if scenario == "malformed_metadata" else json.dumps(release))
(directory / "manifest.json").write_text(manifest_text)
(directory / "binary").write_bytes(binary)
PY
    destination="$temporary/$scenario"
    mkdir "$destination"
    if download_prebuilt "$destination"; then
        [[ $scenario == valid ]] || { printf 'Unexpected success: %s\n' "$scenario" >&2; exit 1; }
        [[ $(< "$destination/release-version") == 2026.11.05.2 ]]
        cmp "$destination/netcontrold.service" packaging/native/netcontrold.service
        [[ $(wc -l < "$fixture/downloads") -eq 4 ]]
    else
        [[ $scenario != valid ]] || { printf 'Valid release rejected\n' >&2; exit 1; }
        [[ ! -e $destination/release-version ]]
        if [[ $scenario != missing_unit && $scenario != empty_unit ]]; then
            ! grep -q raw.githubusercontent.com "$fixture/downloads"
        fi
    fi
done
for cache_scenario in retry corrupt changed new_release incomplete unsafe_directory symlink hardlink locked support_failure; do
    (
        scenario=valid
        fixture="$temporary/release-valid"
        cache_parent="$temporary/cache-$cache_scenario"
        mkdir -m 0700 "$cache_parent"
        cache="$cache_parent/cache"
        first="$cache_parent/first"
        second="$cache_parent/second"
        mkdir "$first" "$second"
        check_prebuilt() {
            [[ $cache_scenario != support_failure ]] || {
                printf 'Fixture release support failure.\n' >&2
                return 1
            }
        }
        prepare_network_plan() {
            printf 'Fixture console setup failure.\n' >&2
            return 1
        }
        if [[ $cache_scenario == support_failure ]]; then
            if prepare_cached_prebuilt "$first" "$cache" > "$cache_parent/stdout" 2> "$cache_parent/stderr"; then exit 1; fi
            [[ ! -e $cache/netcontrold && ! -e $cache/manifest.json ]]
            grep -Fq 'Fixture release support failure' "$cache_parent/stderr"
            exit 0
        fi
        prepare_cached_prebuilt "$first" "$cache" > "$cache_parent/stdout" 2> "$cache_parent/stderr"
        if prepare_network_plan "$first/netcontrold" "$first/network-plan.json" false false \
            > "$cache_parent/stdout" 2> "$cache_parent/stderr"; then exit 1; fi
        [[ -f $cache/netcontrold && -f $cache/manifest.json ]]
        [[ $(stat -c '%a' "$cache") == 700 && $(stat -c '%a:%h' "$cache/netcontrold") == 600:1 ]]
        case $cache_scenario in
            corrupt) printf x >> "$cache/netcontrold" ;;
            changed) printf '\n' >> "$cache/manifest.json" ;;
            new_release)
                cp -R -- "$fixture" "$cache_parent/fixture"
                fixture="$cache_parent/fixture"
                release_version=2026.11.05.3
                python3 - "$fixture" <<'PY'
from pathlib import Path
import sys

directory = Path(sys.argv[1])
for name in ("release.json", "manifest.json"):
    path = directory / name
    path.write_text(path.read_text().replace("2026.11.05.2", "2026.11.05.3"))
PY
                ;;
            incomplete) rm -- "$cache/netcontrold" ;;
            unsafe_directory) chmod 0777 "$cache" ;;
            symlink) rm -- "$cache/netcontrold"; ln -s "$first/netcontrold" "$cache/netcontrold" ;;
            hardlink) ln "$cache/netcontrold" "$cache_parent/other-link" ;;
            locked) exec {held_lock}< "$cache"; flock --exclusive "$held_lock" ;;
        esac
        : > "$fixture/downloads"
        if prepare_cached_prebuilt "$second" "$cache" > "$cache_parent/stdout" 2> "$cache_parent/stderr"; then
            case $cache_scenario in retry|corrupt|changed|new_release|incomplete) ;; *) exit 1 ;; esac
            verify_release_files "$cache" "${release_version:-2026.11.05.2}"
            if [[ $cache_scenario == retry ]]; then
                [[ $(wc -l < "$fixture/downloads") -eq 3 ]]
                ! grep -Fxq 'https://github.com/mayberryjp/firewall_backend/releases/download/v2026.11.05.2/netcontrold-ubuntu-amd64' "$fixture/downloads"
                grep -Fq 'Reusing cached release v2026.11.05.2 binary.' "$cache_parent/stderr"
            else
                [[ $(wc -l < "$fixture/downloads") -eq 4 ]]
                if [[ $cache_scenario == corrupt ]]; then
                    grep -Fq 'Cached binary failed verification' "$cache_parent/stderr"
                fi
            fi
        else
            case $cache_scenario in unsafe_directory|symlink|hardlink|locked) ;; *) cat "$cache_parent/stderr" >&2; exit 1 ;; esac
            [[ ! -s $fixture/downloads && -s $cache_parent/stderr ]]
        fi
    )
done
printf 'Installer cache setup retry, revalidation, replacement, incomplete writes, permissions, links, locking and support-failure tests passed.\n'
unset -f curl
for scenario in valid wrong_version version_failure help_failure missing_option missing_takeover missing_conntrack_ownership missing_plan missing_wizard missing_check; do
    destination="$temporary/prebuilt-$scenario"
    mkdir "$destination"
    printf '2026.11.05.2\n' > "$destination/release-version"
    cat > "$destination/netcontrold" <<'SH'
#!/usr/bin/env bash
case $1 in
    --version)
        [[ $prebuilt_scenario != version_failure ]] || exit 1
        if [[ $prebuilt_scenario == wrong_version ]]; then printf 'netcontrold 2026.11.05.1\n'
        else printf 'netcontrold 2026.11.05.2\n'; fi ;;
    --help)
        [[ $prebuilt_scenario != help_failure ]] || exit 1
        printf '%s\n' NETCONTROL_ALLOW_HOST_SERVICES NETCONTROL_GATEWAY_MONITORING NETCONTROL_SSH_LISTEN NETCONTROL_UPGRADE_CONFIG
        if [[ $prebuilt_scenario != missing_plan ]]; then printf '%s\n' --provision-network; fi
        if [[ $prebuilt_scenario != missing_wizard ]]; then printf '%s\n' --plan-network; fi
        if [[ $prebuilt_scenario != missing_check ]]; then printf '%s\n' --check-network-plan; fi
        if [[ $prebuilt_scenario != missing_takeover ]]; then printf '%s\n' console-host-takeover; fi
        if [[ $prebuilt_scenario != missing_conntrack_ownership ]]; then printf '%s\n' conntrack-tuning-ownership; fi
        if [[ $prebuilt_scenario != missing_option ]]; then printf '%s\n' --configure-updates; fi
        ;;
    *) exit 1 ;;
esac
SH
    export prebuilt_scenario=$scenario
    if check_prebuilt "$destination"; then
        [[ $scenario == valid ]] || exit 1
    else
        [[ $scenario != valid ]] || exit 1
    fi
done
unset prebuilt_scenario
(
    [[ $(main --help) != *--run-id* ]]
    if main --run-id 123; then exit 1; fi
    if main --wan eno1; then exit 1; fi
    if main --yes; then exit 1; fi
    if main --network-plan; then exit 1; fi
    uname() { printf 'unsupported-test-platform\n'; }
    if output=$(main 2>&1); then exit 1; fi
    [[ $output == *'requires Ubuntu Linux amd64'* ]]
)
printf 'Stable release download, verification, compiled version/options, pinned unit, failure and no-run-ID CLI tests passed.\n'

(
trace=''
check_systemd_unit() { return 0; }
install() { trace="$trace install $*;"; }
systemctl() { trace="$trace systemctl $*;"; }
configure_appliance_services() { trace+=' appliance-services;'; }
configure_logging_units() { trace+=' logging-units;'; }
configure_host_logging() { trace+=' host-logging;'; }
configure_snap() { trace+=' snap;'; }
configure_motd() { trace+=' motd;'; }
configure_ntp() { trace+=' ntp;'; }
configure_sysstat_collection() { trace+=' sysstat;'; }
configure_os_updates() { trace+=' os-updates;'; }
configure_upgrade_settings() { trace+=' upgrade-settings;'; }
install_systemd_service
[[ $trace == ' os-updates; snap; motd; ntp; sysstat;'* ]]
[[ $trace == *'install -d -m 0700 /var/lib/netcontrol /var/lib/netcontrol/services /etc/netcontrol/keys;'* ]]
[[ $trace == *'install -m 0644 netcontrold.service /etc/systemd/system/netcontrold.service;'* ]]
[[ $trace == *'systemctl daemon-reload;'* ]]
[[ $trace == *'appliance-services; logging-units; systemctl daemon-reload;'* ]]
[[ $trace == *'systemctl daemon-reload; host-logging;'* ]]
[[ $trace != *'systemctl start'* && $trace != *'systemctl enable'* ]]
trace=''
check_systemd_unit() { return 1; }
if install_systemd_service; then exit 1; fi
[[ -z $trace ]]
for failure_stage in os_updates snap motd ntp sysstat upgrade_settings service_setup logging_units reload logging; do
    trace=''
    check_systemd_unit() { return 0; }
    configure_upgrade_settings() { trace+=' upgrade-settings;'; [[ $failure_stage != upgrade_settings ]]; }
    configure_appliance_services() { trace+=' appliance-services;'; [[ $failure_stage != service_setup ]]; }
    configure_logging_units() { trace+=' logging-units;'; [[ $failure_stage != logging_units ]]; }
    systemctl() { trace+=" systemctl $*;"; [[ $failure_stage != reload ]]; }
    configure_host_logging() { trace+=' host-logging;'; return 1; }
    configure_snap() { trace+=' snap;'; [[ $failure_stage != snap ]]; }
    configure_motd() { trace+=' motd;'; [[ $failure_stage != motd ]]; }
    configure_ntp() { trace+=' ntp;'; [[ $failure_stage != ntp ]]; }
    configure_sysstat_collection() { trace+=' sysstat;'; [[ $failure_stage != sysstat ]]; }
    configure_os_updates() { trace+=' os-updates;'; [[ $failure_stage != os_updates ]]; }
    if install_systemd_service; then exit 1; fi
    if [[ $failure_stage == os_updates ]]; then
        [[ $trace == ' os-updates;' ]]
        continue
    fi
    if [[ $failure_stage == snap ]]; then
        [[ $trace == ' os-updates; snap;' ]]
        continue
    fi
    if [[ $failure_stage == motd ]]; then
        [[ $trace == ' os-updates; snap; motd;' ]]
        continue
    fi
    if [[ $failure_stage == ntp ]]; then
        [[ $trace == ' os-updates; snap; motd; ntp;' ]]
        continue
    fi
    if [[ $failure_stage == sysstat ]]; then
        [[ $trace == ' os-updates; snap; motd; ntp; sysstat;' ]]
        continue
    fi
    if [[ $failure_stage == upgrade_settings ]]; then
        [[ $trace != *'appliance-services;'* ]]
        continue
    fi
    [[ $trace == *'appliance-services;'* ]]
    if [[ $failure_stage == service_setup || $failure_stage == logging_units ]]; then
        [[ $trace != *'systemctl daemon-reload;'* ]]
    else
        [[ $trace == *'systemctl daemon-reload;'* ]]
    fi
done
)
printf 'Prebuilt download verification and service-installation tests passed (mocked GitHub/system commands).\n'

for plan_scenario in wizard supplied approved declined eof wizard_failure check_failure invalid_address; do
    (
        plan_fixture() {
            printf '%s\n' "$*" >> "$temporary/plan-$plan_scenario.commands"
            case $1 in
                --plan-network) [[ $plan_scenario != wizard_failure ]] || return 1; printf '{}\n' > "$2" ;;
                --check-network-plan)
                    [[ $plan_scenario != check_failure ]] || return 1
                    if [[ $plan_scenario == invalid_address ]]; then printf 'not-an-address\n'; else printf '192.168.50.1\n'; fi ;;
                *) return 1 ;;
            esac
        }
        plan_path="$temporary/plan-$plan_scenario.json"
        supplied=true; approved=false
        case $plan_scenario in
            wizard|wizard_failure) supplied=false ;;
            approved) approved=true ;;
        esac
        if [[ $supplied == true ]]; then printf '{}\n' > "$plan_path"; fi
        case $plan_scenario in declined) answer=no ;; eof) answer='' ;; *) answer=yes ;; esac
        if [[ $plan_scenario == eof ]]; then
            if prepare_network_plan plan_fixture "$plan_path" "$supplied" "$approved" </dev/null; then exit 1; fi
        elif address=$(prepare_network_plan plan_fixture "$plan_path" "$supplied" "$approved" <<< "$answer"); then
            case $plan_scenario in wizard|supplied|approved) ;; *) exit 1 ;; esac
            [[ $address == 192.168.50.1 ]]
        else
            case $plan_scenario in wizard|supplied|approved) exit 1 ;; esac
        fi
        if [[ $supplied == true ]]; then ! grep -q -- --plan-network "$temporary/plan-$plan_scenario.commands"; fi
    )
done
printf 'Network plan review, confirmation, cancellation and validation gates passed.\n'

for provision_scenario in success config_failure env_failure reload_failure start_failure http_failure forwarding_failure; do
    provision_directory="$temporary/provision-$provision_scenario"
    mkdir "$provision_directory"
    if (
        provision_fixture() {
            printf 'configure %s\n' "$*" >> "$provision_directory/commands"
            [[ $provision_scenario != config_failure ]]
        }
        install() {
            printf 'install %s\n' "$*" >> "$provision_directory/commands"
            command cat > "$provision_directory/environment"
            [[ $provision_scenario != env_failure ]]
        }
        systemctl() {
            printf 'systemctl %s\n' "$*" >> "$provision_directory/commands"
            [[ $provision_scenario != reload_failure || $1 != daemon-reload ]] || return 1
            [[ $provision_scenario != start_failure || $1 != enable ]]
        }
        curl() {
            printf 'curl %s\n' "$*" >> "$provision_directory/commands"
            [[ $provision_scenario != http_failure ]]
        }
        sysctl() {
            if [[ $provision_scenario == forwarding_failure ]]; then printf '0\n'; else printf '1\n'; fi
        }
        provision_appliance provision_fixture "$provision_directory/network-plan.json" 192.168.50.1
    ); then
        [[ $provision_scenario == success ]] || exit 1
    else
        [[ $provision_scenario != success ]] || exit 1
    fi
    grep -q -- "--provision-network $provision_directory/network-plan.json" "$provision_directory/commands"
    if [[ $provision_scenario == config_failure ]]; then
        ! grep -Eq '^(install|systemctl|curl) ' "$provision_directory/commands"
    else
        [[ $(< "$provision_directory/environment") == NETCONTROL_LISTEN=192.168.50.1:8080 ]]
    fi
    if [[ $provision_scenario == env_failure || $provision_scenario == reload_failure ]]; then
        ! grep -q '^systemctl enable' "$provision_directory/commands"
    fi
    if [[ $provision_scenario == success ]]; then
        grep -q '^systemctl enable --now netcontrold.service' "$provision_directory/commands"
        grep -q 'http://192.168.50.1:8080/' "$provision_directory/commands"
    fi
done
printf 'Appliance provisioning and prerequisite-failure ordering tests passed (mocked host commands).\n'

source ./upgrade.sh
for executable_path in /usr/local/sbin/netcontrold /usr/sbin/netcontrold /opt/netcontrol/netcontrold; do
    root_command() { printf '{ path=%s ; argv[]=%s --backend linux ; ignore_errors=no ; }\n' "$executable_path" "$executable_path"; }
    [[ $(service_binary) == "$executable_path" ]]
done
for fixture_command_line in '' '{ path=/bin/sh ; argv[]=/bin/sh -c netcontrold ; }' '{ path=netcontrold ; }' '{ path=/usr/sbin/netcontrold-other ; }' '{ path=/usr/sbin/netcontrold ; } { path=/opt/netcontrold ; }'; do
    root_command() { printf '%s\n' "$fixture_command_line"; }
    if service_binary; then printf 'Unsafe ExecStart accepted: %s\n' "$fixture_command_line" >&2; exit 1; fi
done
root_command() { return 1; }
if service_binary; then printf 'Failed systemd query accepted\n' >&2; exit 1; fi
printf 'Service executable discovery tests passed (mocked systemd).\n'

for deployment_scenario in success setup_failure deploy_failure; do
    (
        deployment_trace="$temporary/deployment-$deployment_scenario.trace"
        : > "$deployment_trace"
        root_command() {
            [[ $# -eq 5 && $1 == bash && $2 == -c &&
                $3 == 'source "$1"; configure_apparmor && configure_conntrack && configure_link_diagnostics && configure_deny_logging && configure_motd && configure_ntp && configure_appliance_services && configure_logging_units && systemctl daemon-reload' && $4 == bash && $5 == "$PWD/install.sh" ]] || return 1
            printf 'setup;' >> "$deployment_trace"
            [[ $deployment_scenario != setup_failure ]]
        }
        upgrade_binary() {
            [[ $1 == new-binary && $2 == installed-binary && $3 == "$PWD/install.sh" ]] || return 1
            printf 'deploy;' >> "$deployment_trace"
            [[ $deployment_scenario != deploy_failure ]]
        }
        if deploy_upgrade new-binary installed-binary "$PWD/install.sh"; then
            [[ $deployment_scenario == success ]] || exit 1
        else
            [[ $deployment_scenario != success ]] || exit 1
        fi
        if [[ $deployment_scenario == setup_failure ]]; then
            [[ $(< "$deployment_trace") == 'setup;' ]]
        else
            [[ $(< "$deployment_trace") == 'setup;deploy;' ]]
        fi
    )
done
printf 'Upgrade configures AppArmor, conntrack and appliance services/reloads systemd before replacement; setup failures abort (mocked commands).\n'

cat > "$temporary/setup-fixture.sh" <<'EOF'
configure_apparmor() {
    printf 'apparmor\n' >> "$SETUP_TRACE"
    if [[ $SETUP_SCENARIO == apparmor_reboot ]]; then
        printf '[WARN] AppArmor enabled; reboot may be deferred until after upgrade.\n' >&2
    fi
    [[ $SETUP_SCENARIO != apparmor_failure ]]
}
configure_conntrack() {
    printf 'conntrack\n' >> "$SETUP_TRACE"
    [[ $SETUP_SCENARIO != conntrack_failure ]]
}
configure_link_diagnostics() {
    printf 'link-diagnostics\n' >> "$SETUP_TRACE"
    [[ $SETUP_SCENARIO != diagnostics_failure ]]
}
configure_deny_logging() {
    printf 'deny-log\n' >> "$SETUP_TRACE"
    [[ $SETUP_SCENARIO != deny_log_failure ]]
}
configure_motd() {
    printf 'motd\n' >> "$SETUP_TRACE"
    [[ $SETUP_SCENARIO != motd_failure ]]
}
configure_ntp() {
    printf 'ntp\n' >> "$SETUP_TRACE"
    [[ $SETUP_SCENARIO != ntp_failure ]]
}
configure_appliance_services() {
    printf 'services\n' >> "$SETUP_TRACE"
    [[ $SETUP_SCENARIO != services_failure ]]
}
configure_logging_units() {
    printf 'logging-units\n' >> "$SETUP_TRACE"
    [[ $SETUP_SCENARIO != logging_units_failure ]]
}
systemctl() {
    [[ $* == daemon-reload ]] || return 1
    printf 'reload\n' >> "$SETUP_TRACE"
    [[ $SETUP_SCENARIO != reload_failure ]]
}
EOF
for setup_scenario in success apparmor_failure apparmor_reboot conntrack_failure diagnostics_failure deny_log_failure motd_failure ntp_failure services_failure logging_units_failure reload_failure; do
    (
        export SETUP_SCENARIO=$setup_scenario SETUP_TRACE="$temporary/setup-$setup_scenario.trace"
        root_command() { "$@"; }
        upgrade_binary() { printf 'deploy\n' >> "$SETUP_TRACE"; }
        if deploy_upgrade new-binary installed-binary "$temporary/setup-fixture.sh"; then
            [[ $setup_scenario == success || $setup_scenario == apparmor_reboot ]] || exit 1
        else
            [[ $setup_scenario != success && $setup_scenario != apparmor_reboot ]] || exit 1
        fi
        case $setup_scenario in
            success|apparmor_reboot) expected=$'apparmor\nconntrack\nlink-diagnostics\ndeny-log\nmotd\nntp\nservices\nlogging-units\nreload\ndeploy' ;;
            apparmor_failure) expected=apparmor ;;
            conntrack_failure) expected=$'apparmor\nconntrack' ;;
            diagnostics_failure) expected=$'apparmor\nconntrack\nlink-diagnostics' ;;
            deny_log_failure) expected=$'apparmor\nconntrack\nlink-diagnostics\ndeny-log' ;;
            motd_failure) expected=$'apparmor\nconntrack\nlink-diagnostics\ndeny-log\nmotd' ;;
            ntp_failure) expected=$'apparmor\nconntrack\nlink-diagnostics\ndeny-log\nmotd\nntp' ;;
            services_failure) expected=$'apparmor\nconntrack\nlink-diagnostics\ndeny-log\nmotd\nntp\nservices' ;;
            logging_units_failure) expected=$'apparmor\nconntrack\nlink-diagnostics\ndeny-log\nmotd\nntp\nservices\nlogging-units' ;;
            reload_failure) expected=$'apparmor\nconntrack\nlink-diagnostics\ndeny-log\nmotd\nntp\nservices\nlogging-units\nreload' ;;
        esac
        [[ $(< "$SETUP_TRACE") == "$expected" ]]
    )
done
printf 'Upgrade continues with deferred AppArmor reboot; AppArmor setup, conntrack, service setup or systemd reload failures abort before replacement.\n'

for scenario in missing loaded unmanaged conflicting masked install_failure reload_failure; do
    destination="$temporary/setup-$scenario"
    mkdir "$destination"
    if [[ $scenario == conflicting ]]; then printf 'custom unit\n' > "$destination/unit"; fi
    if UPGRADE_TEST_DIRECTORY="$destination" UPGRADE_TEST_SCENARIO="$scenario" bash -c '
        set -euo pipefail
        source ./upgrade.sh
        root_command() {
            printf "%s\n" "$*" >> "$UPGRADE_TEST_DIRECTORY/commands"
            case $1 in
                pgrep) [[ $UPGRADE_TEST_SCENARIO == unmanaged ]] && return 0; return 1 ;;
                install) [[ $UPGRADE_TEST_SCENARIO != install_failure ]] ;;
                systemctl)
                    case $* in
                        *LoadState*)
                            case $UPGRADE_TEST_SCENARIO in
                                loaded) printf "loaded\n" ;;
                                masked) printf "masked\n" ;;
                                *) printf "not-found\n"; return 4 ;;
                            esac ;;
                        *ExecStart*) printf "{ path=/usr/local/sbin/netcontrold ; }\n" ;;
                        *daemon-reload*) [[ $UPGRADE_TEST_SCENARIO != reload_failure ]] ;;
                        *) return 1 ;;
                    esac ;;
                *) return 1 ;;
            esac
        }
        service_target "$PWD" "$UPGRADE_TEST_DIRECTORY/unit"
    '; then
        [[ $scenario == loaded ]] || exit 1
    else
        [[ $scenario != loaded ]] || exit 1
    fi
    ! grep -q '^install ' "$destination/commands"
    if [[ $scenario == conflicting ]]; then [[ $(< "$destination/unit") == 'custom unit' ]]; fi
    ! grep -Eq 'systemctl (start|enable)' "$destination/commands"
done
printf 'Upgrade refuses missing services without provisioning or interface changes (mocked privileged commands).\n'

for scenario in success fail_stage fail_bootstrap fail_logging fail_restart fail_health first_install fail_first_start inactive_existing fail_inactive_start; do
    destination="$temporary/upgrade-$scenario"
    mkdir "$destination"
    printf 'old binary\n' > "$destination/netcontrold"
    if [[ $scenario == first_install || $scenario == fail_first_start ]]; then rm "$destination/netcontrold"; fi
    printf 'new binary\n' > "$destination/new"
    if UPGRADE_TEST_DIRECTORY="$destination" UPGRADE_TEST_SCENARIO="$scenario" bash -c '
        set -euo pipefail
        source ./upgrade.sh
        sleep() { :; }
        root_command() {
            printf "%s\n" "$*" >> "$UPGRADE_TEST_DIRECTORY/commands"
            case $1 in
                "$UPGRADE_TEST_DIRECTORY/"*.upgrade.*)
                    [[ $2 == --configure-updates && $3 == /etc/netcontrol/updates.json &&
                       $UPGRADE_TEST_SCENARIO != fail_bootstrap ]]
                    ;;
                bash)
                    if [[ $3 == '\''source "$1"; configure_host_logging'\'' ]]; then
                        grep -q "^systemctl stop netcontrold.service$" "$UPGRADE_TEST_DIRECTORY/commands" || return 1
                        [[ $UPGRADE_TEST_SCENARIO != fail_logging ]]
                    else
                        [[ $3 == '\''source "$1"; configure_apparmor && configure_conntrack && configure_link_diagnostics && configure_deny_logging && configure_motd && configure_ntp && configure_appliance_services && configure_logging_units && systemctl daemon-reload'\'' ]]
                    fi ;;
                install)
                    printf "routine deployment stdout\n"
                    printf "routine deployment stderr\n" >&2
                    [[ $UPGRADE_TEST_SCENARIO != fail_stage ]] || return 1
                    command cp -- "${@: -2}"
                    ;;
                systemctl)
                    case $2 in
                        start)
                            if [[ ! -f $UPGRADE_TEST_DIRECTORY/started ]]; then
                                touch "$UPGRADE_TEST_DIRECTORY/started"
                                [[ $UPGRADE_TEST_SCENARIO != fail_restart ]] || {
                                    printf "fixture restart failed\n" >&2
                                    return 1
                                }
                                [[ $UPGRADE_TEST_SCENARIO != fail_first_start && $UPGRADE_TEST_SCENARIO != fail_inactive_start ]] || return 1
                            fi
                            ;;
                        is-active)
                            case $UPGRADE_TEST_SCENARIO in
                                first_install|fail_first_start|inactive_existing|fail_inactive_start)
                                    [[ -f $UPGRADE_TEST_DIRECTORY/started ]] || return 1 ;;
                            esac
                            [[ $UPGRADE_TEST_SCENARIO != fail_health || ! -f $UPGRADE_TEST_DIRECTORY/started ]] || return 1
                            ;;
                        show) printf "inactive\n" ;;
                    esac
                    ;;
                pgrep) return 1 ;;
                *) command "$@" ;;
            esac
        }
        deploy_upgrade "$UPGRADE_TEST_DIRECTORY/new" "$UPGRADE_TEST_DIRECTORY/netcontrold" "$PWD/install.sh"
    ' > "$destination/stdout" 2> "$destination/stderr"; then
        [[ $scenario == success || $scenario == first_install || $scenario == inactive_existing ]] || { printf 'Unexpected upgrade success: %s\n' "$scenario" >&2; exit 1; }
        cmp "$destination/new" "$destination/netcontrold"
        grep -Fxq '[OK] Upgrade complete.' "$destination/stderr"
        ! grep -Fq 'routine deployment' "$destination/stdout" "$destination/stderr"
        ! grep -Fq '[FAIL]' "$destination/stderr"
    else
        [[ $scenario != success && $scenario != first_install && $scenario != inactive_existing ]] || { printf 'Valid upgrade failed\n' >&2; exit 1; }
        ! grep -Fq '[OK] Upgrade complete.' "$destination/stderr"
        if [[ $scenario == fail_stage ]]; then
            grep -Fxq '[FAIL] Staging the new binary (exit 1)' "$destination/stderr"
            grep -Fxq 'routine deployment stdout' "$destination/stderr"
            grep -Fxq 'routine deployment stderr' "$destination/stderr"
        elif [[ $scenario == fail_restart ]]; then
            grep -Fxq '[FAIL] Starting Netcontrol (exit 1)' "$destination/stderr"
            grep -Fxq 'fixture restart failed' "$destination/stderr"
        fi
        if [[ $scenario == fail_first_start ]]; then
            [[ ! -e $destination/netcontrold ]]
        else
            [[ $(< "$destination/netcontrold") == 'old binary' ]]
        fi
        if [[ $scenario == fail_stage || $scenario == fail_bootstrap ]]; then
            ! grep -q 'systemctl stop' "$destination/commands"
        else
            [[ $(grep -c 'systemctl stop' "$destination/commands") -eq 2 ]]
            if [[ $scenario == fail_first_start || $scenario == fail_inactive_start || $scenario == fail_logging ]]; then
                [[ $(grep -c 'systemctl start' "$destination/commands") -eq 1 ]]
            else
                [[ $(grep -c 'systemctl start' "$destination/commands") -eq 2 ]]
            fi
        fi
    fi
    if [[ $scenario != fail_stage && $scenario != fail_bootstrap && $scenario != first_install && $scenario != fail_first_start ]]; then
        [[ $(< "$destination/netcontrold.previous") == 'old binary' ]]
    fi
    [[ -z $(find "$destination" -name 'netcontrold.upgrade.*' -print) ]]
done
printf 'Incremental upgrade replacement and recovery tests passed (mocked service commands).\n'

(
    source ./reset.sh
    recovery_directory="$temporary/wifi-recovery"
    recovery_backup="$temporary/wifi-recovery-backup"
    mkdir "$recovery_directory" "$recovery_backup"
    retire_wifi_recovery "$recovery_directory" "$recovery_backup"
    printf 'temporary DHCP configuration\n' > "$recovery_directory/00-00-wifi-recovery.network"
    printf 'operator configuration\n' > "$recovery_directory/10-operator.network"
    retire_wifi_recovery "$recovery_directory" "$recovery_backup"
    [[ ! -e $recovery_directory/00-00-wifi-recovery.network ]]
    [[ $(< "$recovery_backup/wifi-recovery.network") == 'temporary DHCP configuration' ]]
    [[ $(< "$recovery_directory/10-operator.network") == 'operator configuration' ]]
    mkdir "$recovery_directory/00-00-wifi-recovery.network"
    if retire_wifi_recovery "$recovery_directory" "$recovery_backup"; then exit 1; fi
    rmdir "$recovery_directory/00-00-wifi-recovery.network"
)

for reset_scenario in success config_failure env_failure reload_failure start_failure http_failure; do
    reset_directory="$temporary/reset-$reset_scenario"
    mkdir "$reset_directory"
    if (
        source ./reset.sh
        reset_fixture() {
            printf 'reset %s\n' "$*" >> "$reset_directory/commands"
            [[ $reset_scenario != config_failure ]]
        }
        install() {
            printf 'environment\n' >> "$reset_directory/commands"
            command cat > "$reset_directory/environment"
            [[ $reset_scenario != env_failure ]]
        }
        systemctl() {
            printf 'systemctl %s\n' "$*" >> "$reset_directory/commands"
            [[ $* != daemon-reload || $reset_scenario != reload_failure ]] || return 1
            [[ $* != 'enable --now netcontrold.service' || $reset_scenario != start_failure ]]
        }
        curl() {
            printf 'http %s\n' "$*" >> "$reset_directory/commands"
            [[ $reset_scenario != http_failure ]]
        }
        reset_appliance reset_fixture eno1 enp3s0 192.168.0.1/24
    ); then
        [[ $reset_scenario == success ]] || exit 1
    else
        [[ $reset_scenario != success ]] || exit 1
    fi
    grep -q -- '--factory-reset' "$reset_directory/commands"
    grep -q -- '--provision-wan eno1 --provision-lan enp3s0 --provision-lan-address 192.168.0.1/24' "$reset_directory/commands"
    case $reset_scenario in
        config_failure) ! grep -Eq '^environment|^systemctl|^http' "$reset_directory/commands" ;;
        env_failure) ! grep -Eq '^systemctl|^http' "$reset_directory/commands" ;;
        reload_failure) ! grep -Eq 'enable --now|^http' "$reset_directory/commands" ;;
        start_failure) ! grep -q '^http' "$reset_directory/commands" ;;
        success) [[ $(< "$reset_directory/environment") == 'NETCONTROL_LISTEN=192.168.0.1:8080' ]] ;;
    esac
done
(
    source ./reset.sh
    uname() { touch "$temporary/unexpected-reset-host-check"; return 1; }
    for answer in '' n no invalid; do
        if confirm_reset false <<< "$answer"; then printf 'Reset accepted a declined confirmation.\n' >&2; exit 1; fi
        if main <<< "$answer"; then printf 'Reset continued without confirmation.\n' >&2; exit 1; fi
    done
    if confirm_reset false </dev/null; then printf 'Reset accepted EOF.\n' >&2; exit 1; fi
    if main </dev/null; then printf 'Reset continued after EOF.\n' >&2; exit 1; fi
    for answer in y Y yes YES Yes; do
        confirm_reset false <<< "$answer" || exit 1
    done
    confirm_reset true </dev/null || exit 1
    if main --unknown; then printf 'Reset accepted unknown options.\n' >&2; exit 1; fi
    [[ ! -e $temporary/unexpected-reset-host-check ]]
)
printf 'Explicit factory reset and prerequisite-failure ordering tests passed (mocked host commands).\n'

(
    source ./hardening.sh
    hardening_check_host() { :; }
    hardening_check_apparmor() { :; }
    hardening_unit_candidates=(cups.service)
    hardening_package_candidates=(cups)
    hardening_test_plan='Purg cups [1.0]'
    hardening_test_protected=false
    systemctl() {
        [[ $1 == show ]] || { printf 'Unexpected service mutation.\n' >&2; return 1; }
        printf 'loaded\n'
    }
    dpkg-query() {
        if [[ $hardening_test_protected == true ]]; then printf 'installed yes\n'; else printf 'installed\n'; fi
    }
    apt-get() {
        [[ $1 == --simulate ]] || { printf 'Unexpected package mutation.\n' >&2; return 1; }
        printf '%s\n' "$hardening_test_plan"
    }
    install() { printf 'Unexpected filesystem mutation.\n' >&2; return 1; }
    preview=$(main)
    [[ $preview == *'Preview only; nothing changed.'* ]]
    preview=$(main --disable-apparmor)
    [[ $preview == *'WARNING: disabling AppArmor'* && $preview == *'Preview only; nothing changed.'* ]]
    hardening_packages=(cups)
    for hardening_test_plan in 'Remv openssh-server [1.0]' 'Purg cups [1.0]
Remv systemd-networkd [1.0]' 'Inst unexpected [1.0]' 'unrecognized plan'; do
        if hardening_check_purge; then printf 'Unsafe hardening plan accepted.\n' >&2; exit 1; fi
    done
    hardening_test_plan='Purg cups:amd64 [1.0]'
    hardening_check_purge
    hardening_test_protected=true
    if hardening_plan; then printf 'Protected package accepted.\n' >&2; exit 1; fi
    if main --unknown; then exit 1; fi
)

for hardening_test_scenario in success simulation_failure service_failure purge_failure; do
    (
        source ./hardening.sh
        hardening_units=(cups.service)
        hardening_packages=(cups)
        hardening_configure_os_updates() { :; }
        hardening_test_backup="$temporary/hardening-$hardening_test_scenario"
        mkdir "$hardening_test_backup"
        systemctl() {
            printf 'service %s\n' "$*" >> "$hardening_test_backup/commands"
            [[ $1 != disable || $hardening_test_scenario != service_failure ]]
        }
        dpkg-query() { printf 'cups\t1.0\n'; }
        apt-get() {
            printf 'apt %s\n' "$*" >> "$hardening_test_backup/commands"
            if [[ $1 == --simulate ]]; then
                [[ $hardening_test_scenario != simulation_failure ]] || return 1
                printf 'Purg cups [1.0]\n'
            else
                [[ $hardening_test_scenario != purge_failure ]]
            fi
        }
        if hardening_apply_plan "$hardening_test_backup" false; then
            [[ $hardening_test_scenario == success ]] || exit 1
        else
            [[ $hardening_test_scenario != success ]] || exit 1
        fi
        case $hardening_test_scenario in
            simulation_failure) ! grep -q '^service' "$hardening_test_backup/commands" ;;
            service_failure) ! grep -q '^apt --assume-yes' "$hardening_test_backup/commands" ;;
            success)
                grep -q '^apt --assume-yes purge -- cups$' "$hardening_test_backup/commands"
                hardening_disable_apparmor() { printf 'apparmor\n' >> "$hardening_test_backup/commands"; }
                ! grep -q '^apparmor$' "$hardening_test_backup/commands"
                hardening_apply_plan "$hardening_test_backup" true
                grep -q '^apparmor$' "$hardening_test_backup/commands" ;;
        esac
    )
done

for hardening_test_scenario in success grub_failure first_grub_failure; do
    (
        source ./hardening.sh
        hardening_test_directory="$temporary/grub-$hardening_test_scenario"
        hardening_test_backup="$temporary/grub-backup-$hardening_test_scenario"
        mkdir "$hardening_test_directory" "$hardening_test_backup"
        if [[ $hardening_test_scenario != first_grub_failure ]]; then
            printf 'previous configuration\n' > "$hardening_test_directory/99-netcontrol-apparmor.cfg"
        fi
        install() {
            if [[ $1 == -d ]]; then return 0; fi
            command cat > "${@: -1}"
        }
        update-grub() { [[ $hardening_test_scenario == success ]]; }
        systemctl() {
            printf '%s\n' "$*" >> "$hardening_test_backup/commands"
            if [[ $1 == show ]]; then printf 'loaded\n'; fi
        }
        if hardening_disable_apparmor "$hardening_test_backup" "$hardening_test_directory"; then
            [[ $hardening_test_scenario == success ]] || exit 1
            grep -Fq 'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX} apparmor=0"' "$hardening_test_directory/99-netcontrol-apparmor.cfg"
            grep -q '^disable apparmor.service$' "$hardening_test_backup/commands"
            ! grep -Eq -- '--now|stop' "$hardening_test_backup/commands"
        else
            [[ $hardening_test_scenario != success ]] || exit 1
            if [[ $hardening_test_scenario == grub_failure ]]; then
                [[ $(< "$hardening_test_directory/99-netcontrol-apparmor.cfg") == 'previous configuration' ]]
            else
                [[ ! -e $hardening_test_directory/99-netcontrol-apparmor.cfg ]]
            fi
            ! grep -q '^disable' "$hardening_test_backup/commands"
        fi
    )
done
printf 'OS footprint preview, dependency guards, failure ordering and AppArmor boot-option tests passed (mocked host commands).\n'

policy_cases=0
for policy_profile in snap apt; do
  for policy_process in install hardening; do
    for policy_scenario in installed repeat absent missing_unit masked_active runtime_mask query_failure unknown_state disable_failure stop_failure mask_failure verify_failure still_active runtime_only active_job config_override shutdown_override config_query_failure write_failure unsafe_target existing_config; do
        if [[ $policy_profile == snap ]]; then
            case $policy_scenario in active_job|config_override|shutdown_override|config_query_failure|write_failure|unsafe_target|existing_config) continue ;; esac
            policy_units=(snapd.service snapd.socket)
        else
            policy_units=(apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service)
        fi
        policy_cases=$((policy_cases + 1))
        policy_missing_unit=${policy_units[1]}
        policy_directory="$temporary/$policy_profile-$policy_process-$policy_scenario"
        policy_target="$policy_directory/apt/99-netcontrol-no-automatic-updates"
        mkdir -p "$policy_directory/apt"
        : > "$policy_directory/commands"
        if [[ $policy_scenario == existing_config ]]; then
            printf 'APT::Periodic::Enable "1";\n' > "$policy_target"
        elif [[ $policy_scenario == unsafe_target ]]; then
            printf 'keep original\n' > "$policy_directory/original"
            ln -s "$policy_directory/original" "$policy_target"
        fi
        if (
            if [[ $policy_process == hardening ]]; then
                source ./hardening.sh
                hardening_unit_candidates=("${policy_units[@]}")
                hardening_package_candidates=()
                if [[ $policy_profile == snap ]]; then hardening_configure_os_updates() { :; }; fi
                dpkg-query() { printf 'Unexpected package query.\n' >&2; return 1; }
                apt-get() { printf 'Unexpected package mutation.\n' >&2; return 1; }
            fi
            install() {
                if [[ $# -ne 8 || ${1:-} != -d || ${2:-} != -o || ${3:-} != root ||
                      ${4:-} != -g || ${5:-} != root || ${6:-} != -m ||
                      ${7:-} != 0755 || ${8:-} != "$policy_directory/apt" ]]; then
                    printf 'Unexpected APT fixture install command: %s\n' "$*" >&2
                    return 1
                fi
                command install -d -m "$7" -- "$8"
            }
            apt-config() {
                [[ $1 == dump ]] || return 1
                [[ $policy_scenario != config_query_failure ]] || return 1
                if [[ $policy_scenario == config_override ]]; then
                    sed 's/Enable "0"/Enable "1"/' "$policy_target"
                elif [[ $policy_scenario == shutdown_override ]]; then
                    sed 's/InstallOnShutdown "false"/InstallOnShutdown "true"/' "$policy_target"
                else
                    cat "$policy_target"
                fi
            }
            if [[ $policy_scenario == write_failure ]]; then mv() { return 1; }; fi
            systemctl() {
                printf '%s\n' "$*" >> "$policy_directory/commands"
                local operation=$1 unit state active
                shift
                if [[ $operation == show ]]; then
                    unit=$1
                    [[ " ${policy_units[*]} " == *" $unit "* ]] || return 1
                    if [[ ${3:-} == Id ]]; then
                        printf '%s\n' "$unit"
                        return 0
                    fi
                    if [[ $* == *LoadState* ]]; then
                        case $policy_scenario in
                            absent) printf 'not-found\n'; return 4 ;;
                            missing_unit)
                                if [[ $unit == "$policy_missing_unit" ]]; then printf 'not-found\n'; return 4; fi ;;
                            query_failure) return 1 ;;
                            unknown_state) printf 'error\n'; return 0 ;;
                        esac
                        if [[ -e $policy_directory/$unit.masked ||
                              $policy_scenario == masked_active || $policy_scenario == runtime_mask ||
                              $policy_scenario == stop_failure ]]; then
                            printf 'masked\n'
                        else
                            printf 'loaded\n'
                        fi
                        return 0
                    fi
                    if [[ $policy_scenario == verify_failure && -e $policy_directory/$unit.masked ]]; then
                        return 1
                    fi
                    active=active
                    case $unit in
                        apt-daily.service|apt-daily-upgrade.service)
                            if [[ $policy_scenario != active_job ]]; then active=inactive; fi ;;
                    esac
                    if [[ -e $policy_directory/$unit.stopped && $policy_scenario != still_active ]]; then
                        active=inactive
                    fi
                    state=enabled
                    if [[ $policy_scenario == masked_active || $policy_scenario == stop_failure ]]; then
                        state=masked
                    elif [[ $policy_scenario == runtime_mask ]]; then
                        state=masked-runtime
                    fi
                    if [[ -e $policy_directory/$unit.masked ]]; then
                        if [[ $policy_scenario == runtime_only ]]; then state=masked-runtime; else state=masked; fi
                    fi
                    printf 'ActiveState=%s\nUnitFileState=%s\n' "$active" "$state"
                    return 0
                fi
                if [[ $operation == disable ]]; then
                    if [[ $1 == --now ]]; then
                        shift
                        for unit in "$@"; do
                            [[ $unit != apt-daily.service && $unit != apt-daily-upgrade.service ]] || {
                                printf 'APT job would be forcibly stopped.\n' >&2; return 1;
                            }
                        done
                    fi
                fi
                for unit in "$@"; do
                    [[ " ${policy_units[*]} " == *" $unit "* ]] || return 1
                    case $operation in
                        disable)
                            [[ $policy_scenario != disable_failure ]] || return 1
                            case $unit in
                                apt-daily.service|apt-daily-upgrade.service) ;;
                                *) : > "$policy_directory/$unit.stopped" ;;
                            esac ;;
                        stop)
                            [[ $unit != apt-daily.service && $unit != apt-daily-upgrade.service ]] || return 1
                            [[ $policy_scenario != stop_failure ]] || return 1
                            : > "$policy_directory/$unit.stopped" ;;
                        mask)
                            [[ $policy_scenario != mask_failure ]] || return 1
                            : > "$policy_directory/$unit.masked" ;;
                        *) printf 'Unexpected policy command: %s\n' "$operation" >&2; return 1 ;;
                    esac
                done
            }
            if [[ $policy_process == install ]]; then
                if [[ $policy_profile == snap ]]; then
                    configure_snap || exit 1
                    if [[ $policy_scenario == repeat ]]; then configure_snap || exit 1; fi
                else
                    configure_os_updates "$policy_directory/apt" || exit 1
                    if [[ $policy_scenario == repeat ]]; then configure_os_updates "$policy_directory/apt" || exit 1; fi
                fi
            else
                hardening_plan || exit 1
                ! grep -Eq '^(disable|stop|mask) ' "$policy_directory/commands" || exit 1
                [[ ! -e $policy_target || $policy_scenario == existing_config || $policy_scenario == unsafe_target ]] || exit 1
                mkdir "$policy_directory/backup"
                hardening_apply_plan "$policy_directory/backup" false "$policy_directory/apt" || exit 1
                if [[ $policy_scenario == repeat ]]; then
                    hardening_plan || exit 1
                    mkdir "$policy_directory/repeated-backup"
                    hardening_apply_plan "$policy_directory/repeated-backup" false "$policy_directory/apt" || exit 1
                fi
            fi
        ); then
            case $policy_scenario in installed|repeat|absent|missing_unit|masked_active|runtime_mask|existing_config) ;; *) exit 1 ;; esac
            if [[ $policy_scenario == absent ]]; then
                ! grep -Eq '^(disable|stop|mask) ' "$policy_directory/commands"
            else
                for policy_unit in "${policy_units[@]}"; do
                    if [[ $policy_scenario == missing_unit && $policy_unit == "$policy_missing_unit" ]]; then
                        [[ ! -e $policy_directory/$policy_unit.masked ]]
                        continue
                    fi
                    [[ -e $policy_directory/$policy_unit.masked ]]
                    case $policy_unit in
                        apt-daily.service|apt-daily-upgrade.service) expected_active=inactive ;;
                        *) expected_active=active; [[ -e $policy_directory/$policy_unit.stopped ]] ;;
                    esac
                    if [[ $policy_process == hardening ]]; then
                        grep -Fxq "ActiveState=$expected_active" "$policy_directory/backup/$policy_unit.state"
                    fi
                done
            fi
            if [[ $policy_profile == apt ]]; then
                parsed=$(command apt-config -c "$policy_target" dump)
                for key in Enable Update-Package-Lists Download-Upgradeable-Packages Unattended-Upgrade; do
                    grep -Fxq "APT::Periodic::$key \"0\";" "$policy_target"
                    grep -Fxq "APT::Periodic::$key \"0\";" <<< "$parsed"
                done
                [[ $(stat -c '%a' "$policy_target") == 644 ]]
                grep -Fxq 'Unattended-Upgrade::InstallOnShutdown "false";' "$policy_target"
                grep -Fxq 'Unattended-Upgrade::InstallOnShutdown "false";' <<< "$parsed"
                if [[ $policy_process == hardening ]]; then
                    if [[ $policy_scenario == existing_config ]]; then
                        grep -Fxq 'APT::Periodic::Enable "1";' "$policy_directory/backup/apt-periodic.conf"
                        [[ $(< "$policy_directory/backup/apt-periodic.state") == present ]]
                    else
                        [[ $(< "$policy_directory/backup/apt-periodic.state") == absent ]]
                    fi
                fi
            fi
        else
            case $policy_scenario in installed|repeat|absent|missing_unit|masked_active|runtime_mask|existing_config) exit 1 ;; esac
            if [[ $policy_scenario == query_failure || $policy_scenario == unknown_state ]]; then
                ! grep -Eq '^(disable|stop|mask) ' "$policy_directory/commands"
            fi
            if [[ $policy_scenario == disable_failure || $policy_scenario == stop_failure ]]; then
                ! grep -q '^mask ' "$policy_directory/commands"
            fi
            if [[ $policy_scenario == active_job || $policy_scenario == write_failure ]]; then [[ ! -e $policy_target ]]; fi
            if [[ $policy_scenario == unsafe_target ]]; then [[ $(< "$policy_directory/original") == 'keep original' ]]; fi
        fi
        if [[ $policy_profile == apt ]]; then
            ! grep -Eq '^(stop|disable --now).*apt-daily(-upgrade)?\.service' "$policy_directory/commands"
        fi
        [[ -z $(find "$policy_directory/apt" -maxdepth 1 -name '.automatic-updates.*' -print) ]]
    done
  done
done
printf 'Snap/APT install/hardening preview, persistent masks, periodic config, active-job safety, backups and failure tests passed (%s scenarios; mocked systemd, real APT config parser; no package/data removal).\n' "$policy_cases"