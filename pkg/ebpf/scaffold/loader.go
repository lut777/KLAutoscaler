package scaffold

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/go-logr/logr"
)

// bpg2go could not export data structures, so we need to redefine them here
// modification in sync.c must be synced with these structures
// may be someday it could be deleted
type XdpResultT struct {
	Timestamp uint64
	Key       XdpTargetKey
}

type XdpTargetKey struct {
	Ip4      uint32
	Port     uint16
	Nodeport uint16
}

type KlaTargetMapAction struct {
	Action uint32
	Svc    XdpTargetKey
}

type KlaNodePortsAction struct {
	Action   uint32
	Nodeport uint16
}

type loader struct {
	klaTargetMapAct chan KlaTargetMapAction
	klaResultMap    chan XdpResultT
	klaNodeportsAct chan KlaNodePortsAction
	regexpString    string
	log             logr.Logger
	ctx             context.Context
}

var (
	PinPath = "/sys/fs/bpf/"
)

const (
	ActionAdd = iota
	ActionDelete
)

func NewLoader(klaTargetMapAction chan KlaTargetMapAction, klaResultMap chan XdpResultT, klaNodeportsAction chan KlaNodePortsAction,
	regex string, log logr.Logger, ctx context.Context) *loader {
	return &loader{
		klaTargetMapAct: klaTargetMapAction,
		klaResultMap:    klaResultMap,
		klaNodeportsAct: klaNodeportsAction,
		regexpString:    regex,
		log:             log,
		ctx:             ctx,
	}
}

func (l *loader) LoadEbpf() error {

	if err := rlimit.RemoveMemlock(); err != nil {
		l.log.Error(err, "Removing memlock:")
	}

	var xdpobj xdpObjects
	opts := ebpf.CollectionOptions{Maps: ebpf.MapOptions{
		PinPath: PinPath,
	}}
	if err := loadXdpObjects(&xdpobj, &opts); err != nil {
		l.log.Error(err, "loading ebpf failed")
		return err
	}
	defer xdpobj.Close()

	attachIfaces := listIfaces(l.regexpString, l.log)

	var closeLinks []link.Link
	for _, index := range attachIfaces {
		xdplink, err := link.AttachXDP(link.XDPOptions{
			Interface: index,
			Program:   xdpobj.XdpProg,
		})
		if err != nil {
			l.log.Error(err, "failed to attach xdp")
		}
		closeLinks = append(closeLinks, xdplink)
		l.log.Info("xdp attached to iface ", "index", index)
	}

	defer func() {
		for _, l := range closeLinks {
			l.Close()
		}
	}()

	var secobj sysenterconnObjects
	collectionOpts := ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		"kla_target_map":      xdpobj.KlaTargetMap,
		"kla_result_ringbuff": xdpobj.KlaResultRingbuff,
		"kla_nodeports":       xdpobj.KlaNodeports,
	},
		Maps: ebpf.MapOptions{
			PinPath: PinPath,
		},
	}

	if err := loadSysenterconnObjects(&secobj, &collectionOpts); err != nil {
		l.log.Error(err, "loading ebpf failed")
		return err
	}
	defer secobj.Close()

	tp, err := link.Tracepoint("syscalls", "sys_enter_connect", secobj.SysEnterConnect, nil)
	if err != nil {
		l.log.Error(err, "attaching sys_enter_connect failed")
	}
	defer tp.Close()

	l.log.Info("sys_enter_connect attached")

	go editTarget(l.klaTargetMapAct, &xdpobj, l.log, l.ctx)
	go editNodeports(l.klaNodeportsAct, &xdpobj, l.log, l.ctx)
	go receiveResult(l.klaResultMap, &xdpobj, l.log, l.ctx)

	for range l.ctx.Done() {
		return nil
	}

	return nil
}

func listIfaces(regexpString string, log logr.Logger) (index []int) {
	partern := buildRegexp(regexpString)
	if len(partern) == 0 {
		return
	}
	re, err := regexp.Compile(partern)
	if err != nil {
		log.Error(err, "failed to compile regexp")
		return
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		log.Info("list interface failed %s", err)
		return
	}
	for _, iface := range ifaces {
		if re.MatchString(iface.Name) {
			index = append(index, iface.Index)
		}
	}
	return
}

func buildRegexp(regexp string) string {
	parts := strings.Split(regexp, ";")
	var validParts []string
	for _, part := range parts {
		npart := strings.TrimSpace(part)
		if npart != "" {
			validParts = append(validParts, npart)
		}
	}
	if len(validParts) == 0 {
		return "^$"
	}
	return fmt.Sprintf("^(%s)", strings.Join(validParts, "|"))
}

func Checkfeature() error {

	err := features.HaveProgramType(ebpf.XDP)
	if errors.Is(err, ebpf.ErrNotSupported) {
		fmt.Println("XDP program type is not supported")
		return err
	}
	// check if support tracepoint/syscalls/sys_enter_connect
	err = features.HaveProgramType(ebpf.TracePoint)
	if errors.Is(err, ebpf.ErrNotSupported) {
		fmt.Println("TracePoint program type is not supported")
		return err
	}

	return nil
}

func editTarget(klaTargetMapAct chan KlaTargetMapAction, xdpobj *xdpObjects, log logr.Logger, ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case target := <-klaTargetMapAct:
			if target.Action == ActionAdd {
				// insert target info into maps
				log.V(6).Info("Received add target", "target", target)
				if err := xdpobj.KlaTargetMap.Put(&target.Svc.Ip4, &target.Svc); err != nil {
					log.Error(err, "failed to put xdp target map")
				}
				log.V(6).Info("target info inserted into maps")
			} else if target.Action == ActionDelete {
				// delete target info from maps
				log.V(6).Info("Received del target", "target", target)
				if err := xdpobj.KlaTargetMap.Delete(&target.Svc.Ip4); err != nil {
					log.Error(err, "failed to delete xdp target map")
				}
			}
		}
	}
}

func editNodeports(klaNodeportsAct chan KlaNodePortsAction, xdpobj *xdpObjects, log logr.Logger, ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case nodeportAct := <-klaNodeportsAct:
			if nodeportAct.Action == ActionAdd {
				// insert nodeport info into maps
				if err := xdpobj.KlaNodeports.Put(&nodeportAct.Nodeport, &nodeportAct.Nodeport); err != nil {
					log.Error(err, "failed to put xdp nodeport map")
				}
			} else if nodeportAct.Action == ActionDelete {
				// delete nodeport info from maps
				if err := xdpobj.KlaNodeports.Delete(&nodeportAct.Nodeport); err != nil {
					log.Error(err, "failed to delete xdp nodeport map")
				}
			}
		}
	}
}

func receiveResult(klaResultMap chan XdpResultT, xdpobj *xdpObjects, log logr.Logger, ctx context.Context) {
	rd, err := ringbuf.NewReader(xdpobj.KlaResultRingbuff)
	if err != nil {
		log.Error(err, "opening ringbuf reader")
	}
	defer rd.Close()
	var event XdpResultT
	for {
		// break if context is done
		select {
		case <-ctx.Done():
			log.Info("Received signal, exiting..")
			return
		default:
			record, err := rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					log.Info("Received signal, exiting..")
					return
				}
				log.Error(err, "reading from reader")
				continue
			}

			// Parse the ringbuf event entry into a bpfEvent structure.
			if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event); err != nil {
				log.Error(err, "parsing ringbuf event")
				continue
			}
			log.Info("receive event from ebpf")
			klaResultMap <- event
		}
	}
}
