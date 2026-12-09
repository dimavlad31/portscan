# vsftpd actual din Alpine, fără utilizatori anonimi. Rulează în prim-plan pe 21.
FROM alpine:3.20
RUN apk add --no-cache vsftpd
EXPOSE 21
CMD ["vsftpd", "-obackground=NO", "-olisten=YES", "-olisten_ipv6=NO", "-oanonymous_enable=NO", "-oseccomp_sandbox=NO", "/etc/vsftpd/vsftpd.conf"]
