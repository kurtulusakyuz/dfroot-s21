#!/system/bin/sh
# mrun: ksud-less module runner for o1s/HZC2.
# Kullanim: sh mrun.sh {mounts|services|mount-one <id>|install <zip>|
#   install-dir <dir> [zip]|unmount|unmount-one <id>|enable|disable <id>|
#   uninstall <id>|hint|boot}
# Kurallar:
# - overlay YASAK (2 hardlockup). Yeni dosya = dizin-ayna + dir-bind.
# - root olarak script dosyasi DIREKT exec edilmez, hep `sh <dosya>`
#   (DEFEX oldurur). Bu dosyanin kendisi de oyle cagrilir.
# - post-fs-data sadece boot'taki mounts + kurulumdaki mount-one'da kosar.
MODDIR=/data/adb/modules
MIRRORDIR=/data/adb/mirror
MOUNTLIST=/data/adb/mirror/.mounted

log() { echo "mrun: $1"; }
# umask: ayna kopyalari herkesin okuyacagi sekilde (TrustManager app
# uid'iyle okur; 600 olursa depo bos gorunur!)
umask 022

dobind() {
    # $1=src $2=dst [$3=modid]: bind et + hedefi listeye yaz
    mount -o bind "$1" "$2" 2>/dev/null || { log "bind FAIL $2"; return 1; }
    if ! grep -qE "^$2([|]|$)" "$MOUNTLIST" 2>/dev/null; then
        if [ -n "$3" ]; then echo "$2|$3" >> "$MOUNTLIST"; else echo "$2" >> "$MOUNTLIST"; fi
    fi
    log "bind $2"
}

# hedef su an bagli mi? (reboot-artigi kayitlari sessizce dusurmek icin)
is_mounted() { grep -q " $1 " /proc/mounts 2>/dev/null; }

# hedefi her yerde sok (init ns + zygote ns'leri): katman katman
# cozer (stacked bind/tmpfs icin dongu), inatcida lazy.
peel_mount() {
    # $1 = hedef yol
    t="$1"
    [ -n "$t" ] || return 0
    # hicbir yerde bagli degilse tum /proc + nsenter firtinasini atla
    # (bolum-yeni oturumda bu donguler ~1-2 dk yiyordu).
    is_mounted "$t" || return 0
    for i in 1 2 3 4 5 6; do
        timeout 5 umount "$t" 2>/dev/null || break
    done
    timeout 5 umount -l "$t" 2>/dev/null
    ZPIDS=""
    ZPIDS=""
    for d in /proc/[0-9]*; do
        pid=${d#/proc/}
        case "$pid" in *[!0-9]*) continue ;; esac
        if is_zygote_ns "$pid"; then
            [ -d "/proc/$pid" ] || continue
            timeout 8 nsenter -m -t "$pid" -- sh -c "umount '$t' 2>/dev/null; umount -l '$t' 2>/dev/null"
            ZPIDS="$ZPIDS $pid"
        fi
    done
    # calisan uygulamalarin kendi iskeleleri de bag tutar (hayalet sertifika);
    # zygote cocuklarinda da coz.
    APIDS=$(ps -A -o PID,PPID 2>/dev/null | awk -v z="$ZPIDS" 'BEGIN{n=split(z,a)} NR>1{for(i in a) if($2==a[i]) print $1}')
    for pid in $APIDS; do
        case "$pid" in *[!0-9]*|"") continue ;; esac
        [ -d "/proc/$pid" ] || continue
        timeout 8 nsenter -m -t "$pid" -- sh -c "umount '$t' 2>/dev/null; umount -l '$t' 2>/dev/null"
    done
    # hala bagliysa basarisiz say (kayit kalsin, retry)
    is_mounted "$t" && return 1
    return 0
}

# process zygote agacinda mi? (comm "main" olur; cmdline'a bakilir)
is_zygote_ns() {
    # $1 = pid; argv[0]'da zygote geciyorsa dogru
    # (olmus process yarisinda kaybolur -> once varlık bak)
    [ -e "/proc/$1/cmdline" ] || return 1
    c=$(tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | head -c 48) || return 1
    case "$c" in *zygote*) return 0 ;; *) return 1 ;; esac
}

# --- Magisk-protokol yardimcilar (installer.sh minimal) ---
ui_print() { echo "$1"; }
# abort oncesi basarisiz kurulum artiklarini temizler (liste kirlenmesin).
# ABORT_RM kurulum basinda modul dizinine kurulur.
abort() {
    echo "! $1"
    [ -n "$ABORT_RM" ] && rm -rf "$ABORT_RM" 2>/dev/null
    [ -n "$ABORT_TMP" ] && rm -rf "$ABORT_TMP" 2>/dev/null
    exit 1
}
grep_prop() {
    if [ $# -ge 2 ]; then
        _gp_k="$1"; shift
        sed -n "s/^${_gp_k}=//p" "$@" 2>/dev/null | tr -d '\r' | head -n 1
    else
        _gp_v=$(sed -n "s/^${1}=//p" /system/build.prop /system_ext/etc/build.prop \
            /vendor/build.prop /odm/etc/build.prop /product/etc/build.prop 2>/dev/null | tr -d '\r' | head -n 1)
        [ -n "$_gp_v" ] && echo "$_gp_v" || getprop "$1" 2>/dev/null
    fi
}
set_perm() {
    # $1=target $2=uid $3=gid $4=perm [$5=context]
    chown "$2:$3" "$1" 2>/dev/null || chown "$2.$3" "$1" 2>/dev/null
    chmod "$4" "$1" 2>/dev/null
    chcon "${5:-u:object_r:system_file:s0}" "$1" 2>/dev/null || true
}
set_perm_recursive() {
    # $1=dir $2=uid $3=gid $4=dperm $5=fperm [$6=context]
    _spr_ctx="${6:-u:object_r:system_file:s0}"
    find "$1" -type d 2>/dev/null | while IFS= read -r d; do
        chown "$2:$3" "$d" 2>/dev/null || chown "$2.$3" "$d" 2>/dev/null
        chmod "$4" "$d" 2>/dev/null
        chcon "$_spr_ctx" "$d" 2>/dev/null || true
    done
    find "$1" -type f 2>/dev/null | while IFS= read -r f; do
        chown "$2:$3" "$f" 2>/dev/null || chown "$2.$3" "$f" 2>/dev/null
        chmod "$5" "$f" 2>/dev/null
        chcon "$_spr_ctx" "$f" 2>/dev/null || true
    done
}
mktouch() {
    mkdir -p "${1%/*}" 2>/dev/null
    if [ -z "$2" ]; then touch "$1" 2>/dev/null; else echo "$2" > "$1"; fi
    chmod 644 "$1" 2>/dev/null
}

_mrun_unzip() {
    _junk=0; _list=0; _pipe=0; _in_x=0; _dest="."; _z=""; _skip_next=0
    for _a in "$@"; do
        if [ "$_skip_next" = 1 ]; then _skip_next=0; continue; fi
        if [ "$_in_x" = 1 ]; then
            [ "$_a" = "-d" ] && { _in_x=0; _skip_next=1; }
            continue
        fi
        case "$_a" in
            -d) _skip_next=1 ;;
            -d*) ;;
            -x) _in_x=1 ;;
            -*) ;;
            *) [ -z "$_z" ] && { _z="$_a"; break; } ;;
        esac
    done
    if [ -z "$_z" ] || [ ! -d "$_z" ]; then
        /system/bin/unzip "$@"
        return $?
    fi
    _z=""; _in_x=0; _pats=""; _excls=""
    while [ $# -gt 0 ]; do
        if [ "$_in_x" = 1 ]; then
            if [ "$1" = "-d" ]; then
                _in_x=0; _dest="$2"; shift 2; continue
            fi
            _excls="${_excls}${_excls:+
}$1"
            shift; continue
        fi
        case "$1" in
            -d) _dest="$2"; shift 2 ;;
            -d*) _dest="${1#-d}"; shift ;;
            -x) _in_x=1; shift ;;
            -*)
                case "$1" in *j*) _junk=1 ;; esac
                case "$1" in *l*) _list=1 ;; esac
                case "$1" in *p*) _pipe=1 ;; esac
                shift
                ;;
            *)
                if [ -z "$_z" ]; then
                    _z="$1"
                else
                    _pats="${_pats}${_pats:+
}$1"
                fi
                shift
                ;;
        esac
    done
    if [ "$_list" = 1 ]; then
        ( cd "$_z" && find . -type f | sed 's|^\./||' )
        return $?
    fi
    if [ "$_pipe" = 1 ]; then
        [ -n "$_pats" ] || return 1
        while IFS= read -r _p; do
            [ -n "$_p" ] && cat "$_z/$_p"
        done <<EOF_PIPE
$_pats
EOF_PIPE
        return $?
    fi
    mkdir -p "$_dest" || return 1
    _all_files=$(cd "$_z" && find . -type f | sed 's|^\./||')
    if [ -z "$_pats" ]; then
        while IFS= read -r _rel; do
            [ -n "$_rel" ] || continue
            if [ -n "$_excls" ]; then
                _skip=0
                while IFS= read -r _ex; do
                    case "$_rel" in $_ex) _skip=1; break ;; esac
                done <<EOF_EX
$_excls
EOF_EX
                [ "$_skip" = 1 ] && continue
            fi
            if [ "$_junk" = 1 ]; then
                _out="$_dest/$(basename "$_rel")"
            else
                _out="$_dest/$_rel"
                mkdir -p "$(dirname "$_out")"
            fi
            cp -f "$_z/$_rel" "$_out" || return 1
        done <<EOF_ALL0
$_all_files
EOF_ALL0
        return 0
    fi
    _rc=0
    while IFS= read -r _pat; do
        [ -n "$_pat" ] || continue
        _hit=0
        while IFS= read -r _rel; do
            [ -n "$_rel" ] || continue
            case "$_rel" in
                $_pat)
                    _hit=1
                    if [ "$_junk" = 1 ]; then
                        _out="$_dest/$(basename "$_rel")"
                    else
                        _out="$_dest/$_rel"
                        mkdir -p "$(dirname "$_out")"
                    fi
                    cp -f "$_z/$_rel" "$_out" || _rc=1
                    ;;
            esac
        done <<EOF_ALL
$_all_files
EOF_ALL
        [ "$_hit" = 1 ] || _rc=11
    done <<EOF_PAT
$_pats
EOF_PAT
    return "$_rc"
}

is_skipunzip() {
    [ -f "$1" ] && tr -d '\r' < "$1" 2>/dev/null | grep -qE '^[[:space:]]*SKIPUNZIP=1([[:space:]]|$|#)'
}

run_customize() {
    # $1=customize.sh $2=MODPATH $3=TMPDIR $4=ZIPFILE
    _rc_script="$1"; _rc_mod="$2"; _rc_tmp="$3"; _rc_zip="$4"
    ensure_path_su
    # Pre-apply sepolicy.rule if present so custom types (e.g. xposed_file,
    # lsposed_file) exist before customize.sh runs set_perm/chcon.
    if [ -x /system_ext/bin/ksud ]; then
        _sep_tmp="$_rc_tmp/.pre_sepolicy.rule"
        if [ -d "$_rc_zip" ] && [ -s "$_rc_zip/sepolicy.rule" ]; then
            /system_ext/bin/ksud sepolicy apply "$_rc_zip/sepolicy.rule" >/dev/null 2>&1 || true
        elif [ -f "$_rc_zip" ] && /system/bin/unzip -p "$_rc_zip" sepolicy.rule > "$_sep_tmp" 2>/dev/null && [ -s "$_sep_tmp" ]; then
            /system_ext/bin/ksud sepolicy apply "$_sep_tmp" >/dev/null 2>&1 || true
        fi
        rm -f "$_sep_tmp" 2>/dev/null
    fi
    ABI=$(getprop ro.product.cpu.abi)
    case "$ABI" in
        arm64-v8a) MARCH=arm64; IS64=true ;;
        armeabi-v7a|armeabi) MARCH=arm; IS64=false ;;
        x86_64) MARCH=x64; IS64=true ;;
        x86) MARCH=x86; IS64=false ;;
        riscv64) MARCH=riscv64; IS64=true ;;
        *) MARCH="$ABI"; IS64=false ;;
    esac
    (
        unzip() { _mrun_unzip "$@"; }
        BOOTMODE=true
        MODPATH="$_rc_mod"
        TMPDIR="$_rc_tmp"
        ZIPFILE="$_rc_zip"
        OUTFD=1
        ARCH="$MARCH"
        IS64BIT="$IS64"
        API="$(getprop ro.build.version.sdk)"
        KSU=true
        KSU_MAGIC_MOUNT=true
        KSU_VER="v3.2.5"
        KSU_VER_CODE=32601
        KSU_KERNEL_VER_CODE=32601
        MAGISK_VER="27.0"
        MAGISK_VER_CODE=27000
        export BOOTMODE MODPATH TMPDIR ZIPFILE OUTFD ARCH IS64BIT API \
            KSU KSU_MAGIC_MOUNT KSU_VER KSU_VER_CODE KSU_KERNEL_VER_CODE \
            MAGISK_VER MAGISK_VER_CODE
        set --
        . "$_rc_script"
    ) 2>&1
}

sys_dst() {
    # modul system/ altindaki rel yolu gercek hedefe cevir
    # (system/vendor -> /vendor gibi ozel partition eslemesi)
    case "$1" in
        vendor/*) echo "/${1}" ;;
        product/*) echo "/${1}" ;;
        system_ext/*) echo "/${1}" ;;
        odm/*) echo "/${1}" ;;
        *) echo "/system/${1}" ;;
    esac
}

# /system_ext/bin aynasi + su + busybox: PATH'te olup var olmayan
# tek dizin burasiydi (sadece hw+hwservicemanager var). su ve busybox
# buraya konunca tum shell'lerde ciplak bulunur (DEFEX: /system yolu
# oldugu icin root exec serbest). Sadece eksikse kurulur.
ensure_path_su() {
    [ -d /system_ext/bin ] || return 0
    [ -x /data/adb/ksu/bin/su ] || return 0
    chmod 750 /data/adb /data/adb/ksu /data/adb/modules 2>/dev/null
    mdir="$MIRRORDIR/__pathsu/system_ext/bin"
    if [ ! -e "$mdir/.mrun" ]; then
        mkdir -p "$mdir" || return 0
        cp /system_ext/bin/* "$mdir"/ 2>/dev/null
        touch "$mdir/.mrun"
    fi
    cp /data/adb/ksu/bin/su "$mdir"/su 2>/dev/null
    chmod 755 "$mdir"/su 2>/dev/null
    [ -f /data/adb/ksu/bin/busybox ] && {
        cp /data/adb/ksu/bin/busybox "$mdir"/busybox 2>/dev/null
        chmod 755 "$mdir"/busybox 2>/dev/null
    }
    # /data binary'leri root-exec'te DEFEX yer: system-yolu kopyasi ile
    # calisabilir hale gelir (dpolicy_inject_paths bu yollari tanir).
    [ -f /data/adb/ksu/bin/ksud ] && {
        cp /data/adb/ksu/bin/ksud "$mdir"/ksud 2>/dev/null
        chmod 755 "$mdir"/ksud 2>/dev/null
        ln -sf ksud "$mdir"/resetprop 2>/dev/null
    }
    grep -q " /system_ext/bin " /proc/mounts 2>/dev/null || \
        dobind "$mdir" "/system_ext/bin" "__pathsu"
}

# boot temizligi: canli bind varsa DOKUNMA (calisan sistem),
# yoksa bayat ayna/kayitlari sil (onceki boot'tan kalma).
boot_cleanup() {
    live=0
    if [ -f "$MOUNTLIST" ]; then
        while IFS='|' read -r m _id; do
            [ -n "$m" ] || continue
            if is_mounted "$m"; then live=1; break; fi
        done < "$MOUNTLIST" 2>/dev/null
    fi
    if [ "$live" = 1 ]; then
        log "boot-cleanup: live binds present, keeping mirrors"
        return 0
    fi
    log "boot-cleanup: clearing stale mirrors"
    rm -rf "${MIRRORDIR:?}/"* 2>/dev/null
    rm -f "$MOUNTLIST" 2>/dev/null
}

# APEX cacerts enjeksiyonu: init ns'ine bagla, paylasim CANLI
# yayildigi icin zygote/uygulamalar aninda gorur (kanitli).
# nsenter YOK (gereksiz + zygote'lari huzursuz ediyor olabilir).
inject_apex_cacerts() {
    need=0
    for mod in "$MODDIR"/*; do
        [ -d "$mod" ] || continue
        [ -f "$mod/disable" ] && continue
        if ls "$mod"/system/etc/security/cacerts/* 2>/dev/null | grep -q .; then
            need=1; break
        fi
    done
    [ "$need" = 1 ] || log "apex: no CA module present"
    [ -d /apex/com.android.conscrypt/cacerts ] || return 0
    # Fast path: if zygotes see the MODULE cert, everything is
    # fresh (avoids storms on Manager open).
    # A stock name can NEVER be the sentinel (present in clean views).
    STAGE=/data/adb/ksu/cacerts-stage
    sentinel=""
    for mod in "$MODDIR"/*; do
        [ -d "$mod" ] || continue
        [ -f "$mod/disable" ] && continue
        for c in "$mod"/system/etc/security/cacerts/*.0; do
            [ -f "$c" ] && { sentinel=${c##*/}; break 2; }
        done
    done
    if [ -n "$sentinel" ]; then
        fresh=1
        for d in /proc/[0-9]*; do
            pid=${d#/proc/}
            case "$pid" in *[!0-9]*) continue ;; esac
            if is_zygote_ns "$pid"; then
                if ! nsenter -m -t "$pid" -- ls "/apex/com.android.conscrypt/cacerts/$sentinel" >/dev/null 2>&1; then
                    fresh=0; break
                fi
            fi
        done
        if [ "$fresh" = 1 ]; then
            log "apex fresh, skipping"
            return 0
        fi
    fi
    log "apex cacerts inject"
    # Bind kaynagi hedef iskeletten cozulur; ayna baska ns'te yoktur.
    # O yuzden GERCEK bir staging dizini kullan (modülün tmpdir yöntemi).
    STAGE=/data/adb/ksu/cacerts-stage
    mkdir -p "$STAGE"
    # staging: mevcut gorunumdeki dosyalari kopyala (ayna icerigi dahil)
    for c in /system/etc/security/cacerts/*.0; do
        [ -f "$c" ] || continue
        b=${c##*/}
        if [ ! -f "$STAGE/$b" ] || ! cmp -s "$c" "$STAGE/$b"; then
            cp -f "$c" "$STAGE/$b" 2>/dev/null
        fi
    done
    chmod 755 "$STAGE" 2>/dev/null
    chmod 644 "$STAGE"/*.0 2>/dev/null
    # bayat temizligi HER ZAMAN (need kontrolunden once): kaynakta
    # olmayan isim staging'de kalmasin. Yoksa kaldirilan modulun
    # sertifikasi bir sonraki inject'te dirilir (hayalet CA).
    for s in "$STAGE"/*.0; do
        [ -f "$s" ] || continue
        [ -f "/system/etc/security/cacerts/${s##*/}" ] || rm -f "$s"
    done
    if [ "$need" != 1 ]; then
        # CA modulu yok: apex baglarini her iskelekte sok (bayat
        # gorunum kalmasin), staging daginikligini birakma.
        log "apex: no CA modules, peeling"
        peel_mount /apex/com.android.conscrypt/cacerts
        return 0
    fi
    mount -o bind "$STAGE" /apex/com.android.conscrypt/cacerts 2>/dev/null \
        && log "apex-bound in init"
    # zygote iskeleleri + calisan uygulamalar (modülün APP_PIDS döngüsü)
    # pgrep piyango oldugu icin /proc taramasi kullan.
    ZPIDS=""
    for d in /proc/[0-9]*; do
        pid=${d#/proc/}
        case "$pid" in *[!0-9]*) continue ;; esac
        if is_zygote_ns "$pid"; then
            ZPIDS="$ZPIDS $pid"
        fi
    done
    nsenter -m -t 1 -- mount -o bind "$STAGE" /apex/com.android.conscrypt/cacerts 2>/dev/null
    APP_PIDS=$(ps -A -o PID,PPID 2>/dev/null | awk -v z="$ZPIDS" 'BEGIN{n=split(z,a)} NR>1{for(i in a) if($2==a[i]) print $1}')
    n=0
    for pid in $ZPIDS $APP_PIDS; do
        case "$pid" in *[!0-9]*|"") continue ;; esac
        [ -d "/proc/$pid" ] || continue
        if nsenter -m -t "$pid" -- mount -o bind "$STAGE" /apex/com.android.conscrypt/cacerts 2>/dev/null; then
            n=$((n+1))
        fi
    done
    log "apex-bound in $n namespaces"
    # dogrulama: zygote'lar gercekten goruyor mu? (dogum/olum yarisi
    # enjeksiyonu iskalayabilir). bag ya hep vardir ya hic: tek
    # nobetci dosya yeterli. eksik varsa bir tur daha dene.
    miss=0
    sentinel=""
    for f in "$STAGE"/*.0; do
        [ -f "$f" ] && { sentinel=${f##*/}; break; }
    done
    if [ -n "$sentinel" ]; then
        for pid in $ZPIDS; do
            case "$pid" in *[!0-9]*|"") continue ;; esac
            [ -d "/proc/$pid" ] || continue
            if ! nsenter -m -t "$pid" -- ls "/apex/com.android.conscrypt/cacerts/$sentinel" >/dev/null 2>&1; then
                miss=$((miss+1))
                nsenter -m -t "$pid" -- mount -o bind "$STAGE" /apex/com.android.conscrypt/cacerts 2>/dev/null
            fi
        done
    fi
    [ "$miss" = 0 ] && log "apex verified in zygotes" || log "apex retry for $miss zygotes"
}

each_module() {
    # $1 = stage (post-fs-data.sh / service.sh / mounts) [$2 = modid filtresi]
    # install akisi mount-one ile tek modul calistirir (upstream semantik:
    # post-fs-data sadece boot'ta + kurulan module hemen uygulanir).
    for mod in "$MODDIR"/*; do
        [ -d "$mod" ] || continue
        [ -f "$mod/disable" ] && continue
        if [ -n "$2" ] && [ "$(basename "$mod")" != "$2" ]; then continue; fi
        case "$1" in
            mounts)
                [ -f "$mod/skip_mount" ] && continue
                [ -d "$mod/system" ] || continue
                modid=$(basename "$mod")
                # 1. asama: hedefi MEVCUT dosyalar -> file-bind
                ( cd "$mod/system" 2>/dev/null || exit 0
                  find . -type f 2>/dev/null | while read -r f; do
                      rel=${f#./}
                      dst=$(sys_dst "$rel")
                      [ -e "$dst" ] || continue
                      dobind "$mod/system/$rel" "$dst" "$modid"
                  done )
                # 2. asama: hedefi OLMAYAN dosyalar -> dizin-ayna + dir-bind
                # (ayni hedef dizindeki yeni dosyalari grupla)
                ( cd "$mod/system" 2>/dev/null || exit 0
                  find . -type f 2>/dev/null | while read -r f; do
                      rel=${f#./}
                      dst=$(sys_dst "$rel")
                      [ -e "$dst" ] && continue
                      dstdir=$(dirname "$dst")
                      [ -d "$dstdir" ] || continue
                      mdir="$MIRRORDIR/$modid$dstdir"
                      if [ ! -e "$mdir/.mrun" ]; then
                          mkdir -p "$mdir" || continue
                          cp "$dstdir"/* "$mdir"/ 2>/dev/null
                          chmod 755 "$mdir" 2>/dev/null
                          chmod 644 "$mdir"/* 2>/dev/null
                          touch "$mdir/.mrun"
                          dobind "$mdir" "$dstdir" "$modid" || continue
                      fi
                      # reboot sonrasi: ayna durur, bind gider -> tekrar bagla
                      grep -q " $dstdir " /proc/mounts 2>/dev/null \
                          || dobind "$mdir" "$dstdir" "$modid"
                      cp "$mod/system/$rel" "$mdir/" 2>/dev/null \
                          && log "mirror-add $rel" || log "mirror-add FAIL $rel"
                  done )
                ;;
            sepolicy)
                [ -s "$mod/sepolicy.rule" ] || continue
                [ -x /system_ext/bin/ksud ] || continue
                log "sepolicy $mod/sepolicy.rule"
                /system_ext/bin/ksud sepolicy apply "$mod/sepolicy.rule" >/dev/null 2>&1 \
                    || log "sepolicy WARN $mod/sepolicy.rule"
                ;;
            *)
                [ -x "$mod/$1" ] || [ -f "$mod/$1" ] || continue
                log "exec $mod/$1"
                setsid sh "$mod/$1" </dev/null >/dev/null 2>&1 &
                ;;
        esac
    done
}

do_install() {
    # $1 = zip: Magisk-protokol kurulum (customize.sh / install.sh destegi)
    zip="$1"
    [ -f "$zip" ] || abort "! Zip not found: $zip"
    TMPDIR=/data/local/tmp/mrun-inst
    rm -rf "$TMPDIR"; mkdir -p "$TMPDIR" || abort "! No tmp space"
    ABORT_TMP="$TMPDIR"; export ABORT_TMP
    # LMK bicer diye unzip retry (kucuk islerde bile olum gozlemlendi)
    ok=0
    for i in 1 2 3 4 5 6 7 8; do
        if unzip -o -q "$zip" module.prop -d "$TMPDIR" 2>/dev/null && [ -f "$TMPDIR/module.prop" ]; then ok=1; break; fi
        sleep 1
    done
    [ "$ok" = 1 ] || abort "! Unable to extract zip file!"
    id=$(grep_prop id "$TMPDIR/module.prop")
    name=$(grep_prop name "$TMPDIR/module.prop")
    [ -n "$id" ] || abort "! No id in module.prop!"
    case "$id" in [a-zA-Z][a-zA-Z0-9._-]*) ;; *) abort "! Invalid module id: $id" ;; esac
    ui_print "- Installing $name ($id)"
    MODPATH="$MODDIR/$id"
    rm -rf "$MODPATH"; mkdir -p "$MODPATH" || abort "! Cannot create module dir"
    ABORT_RM="$MODPATH"; export ABORT_RM
    if unzip -l "$zip" 2>/dev/null | grep -q "customize.sh"; then
        # modern akis
        if unzip -o -q "$zip" customize.sh -d "$MODPATH" 2>/dev/null && is_skipunzip "$MODPATH/customize.sh"; then
            ui_print "- SKIPUNZIP: customize.sh only"
        else
            ui_print "- Extracting module files"
            ok=0
            for i in 1 2 3 4 5 6 7 8; do
                unzip -o -q "$zip" -x 'META-INF/*' -d "$MODPATH" 2>/dev/null && { ok=1; break; }
                sleep 1
            done
            [ "$ok" = 1 ] || abort "! Extract failed (LMK?)"
            set_perm_recursive "$MODPATH" 0 0 0755 0644
        fi
        if [ -f "$MODPATH/customize.sh" ]; then
            ui_print "- Running customize.sh"
            run_customize "$MODPATH/customize.sh" "$MODPATH" "$TMPDIR" "$zip" \
                || abort "! customize.sh failed"
        fi
        rm -f "$MODPATH/customize.sh"
    else
        # legacy akis: install.sh + callbacks
        unzip -o -q "$zip" module.prop install.sh uninstall.sh -d "$TMPDIR" 2>/dev/null
        [ -f "$TMPDIR/install.sh" ] || abort "! No install.sh!"
        SKIPMOUNT=false; PROPFILE=false; POSTFSDATA=false; LATESTARTSERVICE=false
        print_modname() { ui_print "- $MODNAME"; }
        on_install() { return 0; }
        set_permissions() { return 0; }
        MODNAME="$name"
        . "$TMPDIR/install.sh"
        print_modname
        on_install
        [ -f "$TMPDIR/uninstall.sh" ] && cp -af "$TMPDIR/uninstall.sh" "$MODPATH/uninstall.sh"
        $SKIPMOUNT && touch "$MODPATH/skip_mount"
        $POSTFSDATA && cp -af "$TMPDIR/post-fs-data.sh" "$MODPATH/post-fs-data.sh" 2>/dev/null
        $LATESTARTSERVICE && cp -af "$TMPDIR/service.sh" "$MODPATH/service.sh" 2>/dev/null
        cp -af "$TMPDIR/module.prop" "$MODPATH/module.prop"
        # legacy dosya agaci: system/ dahil her seyi acar
        unzip -o -q "$zip" -x 'META-INF/*' 'module.prop' 'install.sh' 'uninstall.sh' -d "$MODPATH" 2>/dev/null
        set_perm_recursive "$MODPATH" 0 0 0755 0644
    fi
    rm -f "$MODPATH/update" "$MODPATH/remove"
    rm -rf "$TMPDIR"
    ui_print "- Done"
    ABORT_RM=""; ABORT_TMP=""; export ABORT_RM ABORT_TMP
    sh "$0" mount-one "$id"
}

# NOT: ensure_init_ns exec'lediyse buraya donulmez (exec replace).
# Aksi halde zaten init ns'indeyiz, dogrudan devam.

ensure_init_ns() {
    [ -n "$NSENTERED" ] && return 0
    if [ "$(readlink /proc/self/ns/mnt 2>/dev/null)" != "$(readlink /proc/1/ns/mnt 2>/dev/null)" ]; then
        log "entering init mountns"
        # sh ile cagir: shebang exec (/data) DEFEX'e takilir, sh okumak guvenli
        NSENTERED=1 exec /system/bin/toybox nsenter -m -t 1 /system/bin/sh "$0" "$@"
    fi
}
case "$1" in
    mounts|services|unmount|unmount-one|mount-one|boot)
        ensure_init_ns "$@"
        ;;
esac

case "$1" in
    mounts)
        log "stage mounts"
        MRUNT0=$(date +%s)
        # Idempotency: onceki calismanin tmpfs/bind artiklarini once
        # sok (modul script'leri her kostugunda katman yigar).
        # SIRA: once mount'lar (taban), sonra post-fs-data (modul
        # script'i uzerine yazar; örn. CA modulu tmpfs+nsenter yapar).
        # Tersi (once script) script'in bind'larini gotururuyordu.
        peel_mount /system/etc/security/cacerts
        peel_mount /apex/com.android.conscrypt/cacerts
        each_module mounts
        wait
        ensure_path_su
        each_module sepolicy
        # adbd Load'dan once dogduysa PATH su'sunu goremez (bayat iskele);
        # sadece eksikse init'e dirilt (adb bir an duser, geri gelir).
        ADBD=$(pidof adbd 2>/dev/null | tr ' ' '\n' | head -1)
        if [ -n "$ADBD" ] && [ -d "/proc/$ADBD" ]; then
            if ! nsenter -m -t "$ADBD" -- ls /system_ext/bin/su >/dev/null 2>&1; then
                log "adbd ns stale, restarting adbd"
                kill "$ADBD" 2>/dev/null
            fi
        fi
        each_module post-fs-data.sh
        wait
        inject_apex_cacerts
        # dogrulama: beklenen bind'ler gercekten tuttu mu?
        # (LMK baskisinda sessiz olumler oluyor; gorunur kil)
        miss="$MIRRORDIR/.verify-missing"
        rm -f "$miss"; touch "$miss"
        for mod in "$MODDIR"/*; do
            [ -d "$mod" ] || continue
            [ -f "$mod/disable" ] && continue
            [ -f "$mod/skip_mount" ] && continue
            [ -d "$mod/system" ] || continue
            ( cd "$mod/system" 2>/dev/null || exit 0
              find . -type f 2>/dev/null | while read -r f; do
                  rel=${f#./}
                  dst=$(sys_dst "$rel")
                  [ -e "$dst" ] || dst=$(dirname "$dst")
                  # dosya tekil bagli degilse kapsayan dizin bagi da gecer
                  grep -q " $dst " /proc/mounts 2>/dev/null \
                      || grep -q " $(dirname "$dst") " /proc/mounts 2>/dev/null \
                      || echo "$dst" >> "$miss"
              done )
        done
        if [ -s "$miss" ]; then
            log "- WARNING: mounts that did not stick (retry or reboot):"
            cat "$miss" | head -10
        else
            log "- Mounts verified OK"
        fi
        rm -f "$miss"
        log "mounts elapsed $(( $(date +%s) - MRUNT0 ))s"
        ;;
    mount-one)
        # $2 = modid: sadece o modulun mount'lari + script'i
        # (sira: mount once, script sonra - yazar kazanir)
        [ -n "$2" ] || { echo "usage: $0 mount-one <id>"; exit 1; }
        log "stage mount-one $2"
        ensure_path_su
        each_module sepolicy "$2"
        each_module mounts "$2"
        wait
        each_module post-fs-data.sh "$2"
        wait
        inject_apex_cacerts
        [ "$(getprop sys.boot_completed)" = "1" ] && each_module service.sh "$2"
        ;;
    apex)
        # hafif: sadece staging tazeleyip apex enjekte et
        # (zygote restart sonrasi tazeleme icin; mirror/script'lere dokunmaz)
        log "stage apex"
        inject_apex_cacerts
        ;;
    services)
        log "stage services"
        SRVT0=$(date +%s)
        # Restore vm.swappiness (writeback_limit=0 still blocks ZRAM bdev writes).
        if [ "$(cat /proc/sys/vm/swappiness 2>/dev/null)" = "0" ]; then
            _sw=$(/system/bin/getprop sys.sysctl.swappiness 2>/dev/null)
            case "$_sw" in ''|*[!0-9]*|0) _sw=130 ;; esac
            echo "$_sw" > /proc/sys/vm/swappiness 2>/dev/null \
                && log "restored vm.swappiness=$_sw"
        fi
        # Peel any leaked tmpfs on /data/resource-cache before launching services.
        _rc_n=0
        while grep -q " /data/resource-cache .* tmpfs " /proc/self/mountinfo 2>/dev/null; do
            umount -l /data/resource-cache 2>/dev/null || break
            _rc_n=$((_rc_n + 1))
            [ "$_rc_n" -ge 100 ] && break
        done
        [ "$_rc_n" -gt 0 ] && log "peeled $_rc_n leaked /data/resource-cache tmpfs"

        # Apply bridge policy for Vector/LSPosed; launch Vector in an isolated
        # rslave mount ns so its /data/resource-cache tmpfs never leaks to zygote64.
        for lspm in zygisk_vector zygisk_lsposed; do
            [ -d "$MODDIR/$lspm" ] || continue
            [ -f "$MODDIR/$lspm/disable" ] || [ -f "$MODDIR/$lspm/remove" ] && continue
            if [ -s /data/adb/ksu/lspd-bridge.sepolicy ] && [ -x /system_ext/bin/ksud ]; then
                /system_ext/bin/ksud sepolicy apply /data/adb/ksu/lspd-bridge.sepolicy >/dev/null 2>&1 \
                    || log "lspd sepolicy WARN"
            fi
            if [ "$lspm" = zygisk_vector ]; then
                if [ -f "$MODDIR/$lspm/service.sh" ]; then
                    sed -i 's|^unshare .*daemon.*|exit 0  # launched by mrun with rslave isolation|' \
                        "$MODDIR/$lspm/service.sh" 2>/dev/null
                fi
                if ! pidof vectord >/dev/null 2>&1; then
                    # Import zygote64 runtime env (sud invokes mrun with envp=NULL)
                    # and move to the root cgroup so USB/adbd resets do not kill it.
                    /system/bin/setsid /system/bin/unshare -m /system/bin/sh -c '
                        echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null
                        echo -1000 > /proc/self/oom_score_adj 2>/dev/null
                        _zp=$(/system/bin/pidof zygote64 2>/dev/null | /system/bin/sed "s/ .*//")
                        if [ -n "$_zp" ] && [ -r "/proc/$_zp/environ" ]; then
                            _e=$(/system/bin/tr "\0" "\n" < "/proc/$_zp/environ")
                            while IFS= read -r _kv; do
                                case "$_kv" in ANDROID_SOCKET_*|"") continue ;; *=*) export "$_kv" ;; esac
                            done <<EOF
$_e
EOF
                        fi
                        export PATH="/system_ext/bin:${PATH:-/system/bin:/vendor/bin}"
                        /system_ext/bin/busybox mount --make-rslave / || exit 1
                        cd "$1" || exit 1
                        exec /system/bin/sh "$1/daemon" --system-server-max-retry=3
                    ' _ "$MODDIR/$lspm" >/dev/null 2>&1 </dev/null &
                    log "vectord started (isolated rslave ns, root cgroup)"
                fi
                break
            else
                if ! pidof lspd >/dev/null 2>&1 && ! pgrep -f "daemon [--]force" >/dev/null 2>&1; then
                    setsid sh -c "echo -1000 > /proc/self/oom_score_adj 2>/dev/null; \
while true; do $MODDIR/$lspm/daemon --force; sleep 1; done" \
                        >/dev/null 2>&1 </dev/null &
                    log "lspd supervisor started ($lspm, oom-protected)"
                fi
                break
            fi
        done
        each_module service.sh
        log "services elapsed $(( $(date +%s) - SRVT0 ))s"
        ;;
    install)
        [ -n "$2" ] || { echo "usage: $0 install <zip>"; exit 1; }
        do_install "$2"
        ;;
    install-dir)
        # $2 = onceden acilmis modul dizini [$3 = orijinal zip (customize ZIPFILE)]
        [ -d "$2" ] || abort "! No such directory: $2"
        [ -f "$2/module.prop" ] || abort "! No module.prop!"
        id=$(grep_prop id "$2/module.prop")
        [ -n "$id" ] || abort "! No id in module.prop!"
        case "$id" in [a-zA-Z][a-zA-Z0-9._-]*) ;; *) abort "! Invalid module id: $id" ;; esac
        name=$(grep_prop name "$2/module.prop")
        ui_print "- Installing $name ($id)"
        MODPATH="$MODDIR/$id"
        TMPDIR=/data/local/tmp/mrun-inst
        rm -rf "$TMPDIR"; mkdir -p "$TMPDIR" || abort "! No tmp space"
        cp -f "$2/module.prop" "$TMPDIR/module.prop" 2>/dev/null
        rm -rf "$MODPATH"; mkdir -p "$MODPATH" || abort "! Cannot create module dir"
        ABORT_RM="$MODPATH"; ABORT_TMP="$TMPDIR"; export ABORT_RM ABORT_TMP
        if [ -f "$2/customize.sh" ] && is_skipunzip "$2/customize.sh"; then
            ui_print "- SKIPUNZIP: customize.sh only"
        else
            ui_print "- Extracting module files"
            cp -rf "$2"/* "$MODPATH"/ 2>/dev/null
            cp -rf "$2"/.git* "$MODPATH"/ 2>/dev/null
            rm -rf "$MODPATH/META-INF" "$MODPATH/customize.sh"
            set_perm_recursive "$MODPATH" 0 0 0755 0644
        fi
        if [ -f "$2/customize.sh" ]; then
            ui_print "- Running customize.sh"
            run_customize "$2/customize.sh" "$MODPATH" "$TMPDIR" "${3:-$2}" \
                || abort "! customize.sh failed"
        elif [ -f "$2/install.sh" ]; then
            ui_print "- Running install.sh (legacy)"
            SKIPMOUNT=false; PROPFILE=false; POSTFSDATA=false; LATESTARTSERVICE=false
            print_modname() { ui_print "- $MODNAME"; }
            on_install() { return 0; }
            set_permissions() { return 0; }
            MODNAME="$name"; MODPATH="$MODPATH"; TMPDIR="$TMPDIR"
            . "$2/install.sh"
            print_modname
            on_install
        fi
        rm -f "$MODPATH/update" "$MODPATH/remove" "$MODPATH/customize.sh"
        rm -rf "$TMPDIR"
        ui_print "- Done"
        ABORT_RM=""; ABORT_TMP=""; export ABORT_RM ABORT_TMP
        # dokunulmaz - upstream semantik). Tum modul mount'lari
        # sadece boot'taki mounts asamasinda calisir.
        sh "$0" mount-one "$id"
        ;;
    hint)
        # manager APK yolunu taht ipucuna yaz (paket yoksa sessiz cik)
        P=$(cmd package path me.weishu.kernelsu 2>/dev/null | cut -d: -f2)
        [ -n "$P" ] || exit 0
        echo "$P" > /data/adb/ksu/.manager_apk && log "hint: $P"
        # libadbroot.so'yu manager lib'inden senkronla (ADB Root onkosulu)
        L=$(dirname "$P")/lib/arm64/libadbroot.so
        if [ -f "$L" ]; then
            mkdir -p /data/adb/ksu/lib
            cp "$L" /data/adb/ksu/lib/libadbroot.so 2>/dev/null
            chmod 755 /data/adb/ksu/lib/libadbroot.so 2>/dev/null
        fi
        ;;
    boot)
        # boot zinciri girisi: temizlik + mounts + services (+ PATH su)
        log "stage boot"
        boot_cleanup
        ensure_path_su
        sh "$0" mounts
        sh "$0" services
        ;;
    unmount)
        # hepsi: SADECE bizim listemizdekileri coz
        # bagli OLMAYAN kayitlar sessizce duser (reboot artigi)
        # basarisizlar listede kalir (retry icin)
        # + paylasilan cacerts her iskelette sokulur (oksuz bind'ler icin)
        peel_mount /system/etc/security/cacerts
        peel_mount /apex/com.android.conscrypt/cacerts
        [ -f "$MOUNTLIST" ] || { log "nothing mounted"; exit 0; }
        tmp="$MOUNTLIST.new"
        rm -f "$tmp"; touch "$tmp"
        while IFS='|' read -r m _id; do
            [ -n "$m" ] || continue
            is_mounted "$m" || continue
            peel_mount "$m" && log "unmounted $m" || {
                echo "$m${_id:+|$_id}" >> "$tmp"
                log "unmount FAILED (kept) $m"
            }
        done < "$MOUNTLIST"
        mv "$tmp" "$MOUNTLIST"
        ;;
    unmount-one)
        # $2 = modid: sadece o modulun bind'lerini coz
        [ -f "$MOUNTLIST" ] || exit 0
        tmp="$MOUNTLIST.new"
        rm -f "$tmp"; touch "$tmp"
        while IFS='|' read -r m mid; do
            [ -n "$m" ] || continue
            if [ "$mid" = "$2" ]; then
                is_mounted "$m" || continue
                peel_mount "$m" && log "unmounted $m" || {
                    echo "$m|$mid" >> "$tmp"
                    log "unmount FAILED (kept) $m"
                }
            else
                echo "$m${mid:+|$mid}" >> "$tmp"
            fi
        done < "$MOUNTLIST"
        mv "$tmp" "$MOUNTLIST"
        ;;
    enable|disable)
        # $2 = modid
        [ -d "$MODDIR/$2" ] || { log "not found: $2"; exit 1; }
        if [ "$1" = "disable" ]; then touch "$MODDIR/$2/disable"; else rm -f "$MODDIR/$2/disable"; fi
        log "$1d $2"
        ;;
    uninstall)
        # $2 = modid: uninstall.sh + bind coz + sil
        [ -d "$MODDIR/$2" ] || { log "not found: $2"; exit 1; }
        if [ -f "$MODDIR/$2/uninstall.sh" ]; then
            log "- Running uninstall.sh"
            sh "$MODDIR/$2/uninstall.sh" 2>&1 | head -20
        fi
        # modul cacerts tasiyorsa ve baska hicbir etkin modul
        # tasimiyorsa, paylasilan cacerts bind'lerini de sok
        # (modul script'lerinin takipsiz bind'leri dahil)
        had_ca=0
        ls "$MODDIR/$2"/system/etc/security/cacerts/* 2>/dev/null | grep -q . && had_ca=1
        # kaldirilan modulun sertifika isimleri (sonradan hayalet
        # kontrolu icin; dizin silinmeden once alinir)
        cafiles=""
        if [ "$had_ca" = 1 ]; then
            for c in "$MODDIR/$2"/system/etc/security/cacerts/*; do
                [ -f "$c" ] && cafiles="$cafiles ${c##*/}"
            done
        fi
        sh "$0" unmount-one "$2"
        rm -rf "$MODDIR/$2" "$MIRRORDIR/$2"
        if [ "$had_ca" = 1 ]; then
            other_ca=0
            for mod in "$MODDIR"/*; do
                [ -d "$mod" ] || continue
                [ -f "$mod/disable" ] && continue
                ls "$mod"/system/etc/security/cacerts/* 2>/dev/null | grep -q . && { other_ca=1; break; }
            done
            if [ "$other_ca" = 0 ]; then
                log "- Peeling shared cacerts binds"
                peel_mount /system/etc/security/cacerts
                peel_mount /apex/com.android.conscrypt/cacerts
                # staging'i de temizle (inject'e kalmadan)
                for b in $cafiles; do
                    rm -f "/data/adb/ksu/cacerts-stage/$b" 2>/dev/null
                done
                # tmpfs inadi (uygulama acik dosya tutar): 3 tur dene
                for try in 1 2 3; do
                    left=0
                    for b in $cafiles; do
                        [ -f "/system/etc/security/cacerts/$b" ] && left=1
                        [ -f "/apex/com.android.conscrypt/cacerts/$b" ] && left=1
                    done
                    [ "$left" = 0 ] && break
                    log "- cacerts ghost persists, repeel ($try/3)"
                    sleep 2
                    peel_mount /system/etc/security/cacerts
                    peel_mount /apex/com.android.conscrypt/cacerts
                done
                if grep -q "cacerts" /proc/mounts 2>/dev/null; then
                    log "- WARNING: stale cacerts binds remain (close apps using them, retry uninstall)"
                fi
            fi
        fi
        log "- Uninstalled $2"
        ;;
    *)
        echo "usage: $0 {mounts|apex|services|install <zip>|install-dir <dir> [zip]|unmount|unmount-one <id>|mount-one <id>|enable|disable|uninstall <id>|hint|boot}"
        exit 1
        ;;
esac
