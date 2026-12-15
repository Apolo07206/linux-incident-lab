# /etc/bash.bashrc - Configuración global interactiva no bloqueante (linux-incident-lab)
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Salir inmediatamente en shells no interactivas
case $- in
    *i*) ;;
    *) return ;;
esac

unset TMOUT
PROMPT_COMMAND=''

# Evitar bloqueo de terminal por control de flujo XON/XOFF (Ctrl+S)
stty -ixon 2>/dev/null || true

shopt -s checkwinsize

if [ -z "${PS1:-}" ]; then
    PS1='\u@\h:\w\$ '
fi
