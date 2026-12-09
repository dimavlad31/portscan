# OpenSSH din Alpine 3.18 (9.3p2). Doar ascultă pe 22: autentificarea prin parolă și root sunt dezactivate.
FROM alpine:3.18
RUN apk add --no-cache openssh-server \
 && ssh-keygen -A \
 && printf 'PasswordAuthentication no\nPermitRootLogin no\nKbdInteractiveAuthentication no\n' >> /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
