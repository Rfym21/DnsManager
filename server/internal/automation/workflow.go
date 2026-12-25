package automation

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"sort"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/store"
)

// WorkflowNode has only numeric parameters and existing resource references.
// Zero is the terminal edge. A failure edge may only send a notification.
type WorkflowNode struct {
	ID            int    `json:"id"`
	Kind          string `json:"kind"`
	TargetID      string `json:"target_id,omitempty"`
	TargetVersion int64  `json:"target_version,omitempty"`
	Days          int    `json:"days,omitempty"`
	Seconds       int    `json:"seconds,omitempty"`
	Next          int    `json:"next,omitempty"`
	Otherwise     int    `json:"otherwise,omitempty"`
	OnFailure     int    `json:"on_failure,omitempty"`
}

// WorkflowDefinition starts at the first listed node. References bind config versions.
type WorkflowDefinition struct {
	CertificateID      string         `json:"certificate_id"`
	CertificateVersion int64          `json:"certificate_version"`
	Nodes              []WorkflowNode `json:"nodes"`
}

// WorkflowVersion keeps a definition immutable across publication and rollback.
type WorkflowVersion struct {
	ID            string             `json:"id"`
	CertificateID string             `json:"certificate_id"`
	Version       int64              `json:"version"`
	Revision      int64              `json:"revision"`
	State         string             `json:"state"`
	Automatic     bool               `json:"automatic"`
	Definition    WorkflowDefinition `json:"definition"`
	CreatedAt     time.Time          `json:"created_at"`
	ownerID       string
	bindings      map[string]int64
}

// WorkflowStep records a single attempt, including the original child job reference.
type WorkflowStep struct {
	NodeID  int        `json:"node_id"`
	Kind    string     `json:"kind"`
	State   string     `json:"state"`
	JobID   string     `json:"job_id,omitempty"`
	Message string     `json:"message,omitempty"`
	Until   *time.Time `json:"until,omitempty"`
}

// WorkflowRun is a resumable execution tied to one immutable workflow version.
type WorkflowRun struct {
	ID            string         `json:"id"`
	WorkflowID    string         `json:"workflow_id"`
	CertificateID string         `json:"certificate_id"`
	Version       int64          `json:"version"`
	Revision      int64          `json:"revision"`
	State         string         `json:"state"`
	Current       int            `json:"current"`
	Steps         []WorkflowStep `json:"steps"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	ownerID       string
	fingerprint   string
}

// WorkflowPreview describes a read-only path assuming successful external actions.
type WorkflowPreview struct {
	Steps   []WorkflowStep `json:"steps"`
	Changes []string       `json:"changes"`
}

// WorkflowResource exposes only selector metadata, never object configuration.
type WorkflowResource struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	Version       int64  `json:"version"`
	CertificateID string `json:"certificate_id,omitempty"`
}

// WorkflowCatalog includes archived definitions to render historical executions.
type WorkflowCatalog struct {
	Versions  []WorkflowVersion  `json:"versions"`
	Runs      []WorkflowRun      `json:"runs"`
	Resources []WorkflowResource `json:"resources"`
}

// WorkflowPublishRequest compares the revision and optionally takes over scheduling.
type WorkflowPublishRequest struct {
	Revision  int64 `json:"revision"`
	Automatic bool  `json:"automatic,omitempty"`
}

// WorkflowRunRequest deduplicates client retries of a manual start.
type WorkflowRunRequest struct {
	Revision  int64  `json:"revision"`
	RequestID string `json:"request_id"`
}

// WorkflowRevisionRequest guards run control against stale browser state.
type WorkflowRevisionRequest struct {
	Revision int64 `json:"revision"`
}

// WorkflowError is a public validation message containing no remote output.
type WorkflowError string

func (e WorkflowError) Error() string { return string(e) }

var workflowID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
var workflowRequestID = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,64}$`)

func (d WorkflowDefinition) node(id int) WorkflowNode {
	for _, n := range d.Nodes {
		if n.ID == id {
			return n
		}
	}
	return WorkflowNode{}
}

func (d WorkflowDefinition) validateGraph() error {
	if !workflowID.MatchString(d.CertificateID) || d.CertificateVersion < 1 || len(d.Nodes) < 1 || len(d.Nodes) > 64 {
		return WorkflowError("请选择证书并配置 1 到 64 个节点")
	}
	seen := map[int]bool{}
	deployments := map[string]int{}
	issuer := 0
	for _, n := range d.Nodes {
		if n.ID < 1 || n.ID > 9999 || seen[n.ID] {
			return WorkflowError("节点编号必须是唯一的正整数，最大 9999")
		}
		seen[n.ID] = true
		target := n.Kind == "deploy" || n.Kind == "verify" || n.Kind == "notify"
		if target && (!workflowID.MatchString(n.TargetID) || n.TargetVersion < 1) || !target && (n.TargetID != "" || n.TargetVersion != 0) {
			return WorkflowError("请选择正确的目标及配置版本")
		}
		if n.Kind != "condition" && (n.Days != 0 || n.Otherwise != 0) || n.Kind != "wait" && n.Seconds != 0 {
			return WorkflowError("节点包含不适用的参数")
		}
		if n.OnFailure != 0 {
			dest := d.node(n.OnFailure)
			if dest.Kind != "notify" || dest.Next != 0 || n.Kind == "notify" || n.Kind == "condition" || n.Kind == "wait" {
				return WorkflowError("失败分支只能连接到终止通知节点")
			}
		}
		switch n.Kind {
		case "issue", "renew":
			if issuer != 0 {
				return WorkflowError("每个流程最多一次签发或续期")
			}
			issuer = n.ID
		case "condition":
			if n.Days < 1 || n.Days > 365 || n.Next == n.Otherwise {
				return WorkflowError("临期条件需设置 1 至 365 天及不同的命中与未命中分支")
			}
		case "wait":
			if n.Seconds < 1 || n.Seconds > 604800 {
				return WorkflowError("等待时间应为 1 至 604800 秒")
			}
		case "deploy":
			if deployments[n.TargetID] != 0 {
				return WorkflowError("同一个部署目标只允许提交一次")
			}
			deployments[n.TargetID] = n.ID
		case "verify", "notify":
		default:
			return WorkflowError("节点类型不支持")
		}
	}
	// Track paths with the given node removed. This checks that every route to a
	// verification went through its deployment, without enumerating exponential paths.
	reachable := func(skip int) (map[int]bool, error) {
		visited := map[int]bool{}
		stack := map[int]bool{}
		var visit func(int) error
		visit = func(id int) error {
			if id == 0 || id == skip {
				return nil
			}
			if !seen[id] {
				return WorkflowError("分支引用了不存在的节点")
			}
			if stack[id] {
				return WorkflowError("流程不能包含环路")
			}
			if visited[id] {
				return nil
			}
			stack[id] = true
			n := d.node(id)
			for _, child := range []int{n.Next, n.Otherwise, n.OnFailure} {
				if e := visit(child); e != nil {
					return e
				}
			}
			delete(stack, id)
			visited[id] = true
			return nil
		}
		return visited, visit(d.Nodes[0].ID)
	}
	all, err := reachable(0)
	if err != nil {
		return err
	}
	if len(all) != len(d.Nodes) {
		return WorkflowError("流程存在从入口无法到达的节点")
	}
	for _, n := range d.Nodes {
		if n.Kind == "verify" {
			without, _ := reachable(deployments[n.TargetID])
			if without[n.ID] {
				return WorkflowError("核验前的每条分支都必须先部署同一目标")
			}
		}
		if n.Kind == "deploy" && issuer != 0 {
			without, _ := reachable(issuer)
			if without[n.ID] {
				return WorkflowError("每条部署分支都应在签发或续期之后")
			}
		}
	}
	return nil
}

func (r *Runner) workflowObject(ctx context.Context, id, kind string, version int64) (store.Object, error) {
	o, err := r.Store.Object(ctx, id)
	if err != nil {
		return o, err
	}
	if o.Kind != kind || !o.Active || o.ID != id {
		return o, WorkflowError("资源类型不匹配或已停用")
	}
	if version != 0 && o.ConfigVersion != version {
		return o, store.ErrConflict
	}
	return o, nil
}

// Resolve all indirect references on creation and compare them again before
// publishing and executing. A credentials edit must not silently change authority.
func (r *Runner) workflowBindings(ctx context.Context, d WorkflowDefinition) (CertificateData, map[string]int64, error) {
	var c CertificateData
	if err := d.validateGraph(); err != nil {
		return c, nil, err
	}
	o, err := r.workflowObject(ctx, d.CertificateID, "certificates", d.CertificateVersion)
	if err != nil {
		return c, nil, err
	}
	if err = json.Unmarshal(o.Data, &c); err != nil {
		return c, nil, err
	}
	versions := map[string]int64{}
	bindAccount := func(id, kind string) error {
		if id == "" {
			return WorkflowError("签发或部署账户缺失，导入证书不能签发或续期")
		}
		account, e := r.workflowObject(ctx, id, kind, 0)
		if e == nil {
			versions[id] = account.ConfigVersion
		}
		return e
	}
	for _, n := range d.Nodes {
		switch n.Kind {
		case "issue", "renew":
			err = bindAccount(c.AccountID, "issuer_accounts")
		case "notify":
			_, err = r.workflowObject(ctx, n.TargetID, "notification_channels", n.TargetVersion)
		case "deploy", "verify":
			target, e := r.workflowObject(ctx, n.TargetID, "deployments", n.TargetVersion)
			if e != nil {
				return c, nil, e
			}
			var data DeploymentData
			if json.Unmarshal(target.Data, &data) != nil || data.CertificateID != o.ID {
				return c, nil, WorkflowError("部署目标未绑定所选证书")
			}
			if n.Kind == "deploy" {
				err = bindAccount(data.AccountID, "deploy_accounts")
			} else {
				view, e := DeploymentChecks(ctx, r.Store, target.ID)
				if e != nil {
					return c, nil, e
				}
				if !view.Enabled {
					return c, nil, WorkflowError("请先为部署目标启用线上证书核验")
				}
				versions["check:"+target.ID] = view.Version
			}
		}
		if err != nil {
			return c, nil, err
		}
	}
	return c, versions, nil
}

func (r *Runner) validateWorkflow(ctx context.Context, v WorkflowVersion) (CertificateData, error) {
	cert, current, err := r.workflowBindings(ctx, v.Definition)
	if err == nil && !maps.Equal(v.bindings, current) {
		err = store.ErrConflict
	}
	return cert, err
}

func (n WorkflowNode) branch(c CertificateData, now time.Time) (int, string) {
	if !c.NotAfter.IsZero() && !c.NotAfter.After(now.Add(time.Duration(n.Days)*24*time.Hour)) {
		return n.Next, "命中临期条件"
	}
	return n.Otherwise, "未命中临期条件"
}

// PreviewWorkflow evaluates using the current certificate and never queues jobs.
func (r *Runner) PreviewWorkflow(ctx context.Context, d WorkflowDefinition) (WorkflowPreview, error) {
	out := WorkflowPreview{Changes: []string{}}
	c, bindings, err := r.workflowBindings(ctx, d)
	if err != nil {
		return out, err
	}
	now := time.Now().UTC()
	for id := d.Nodes[0].ID; id != 0; {
		n := d.node(id)
		next := n.Next
		message := "预计执行"
		if n.Kind == "condition" {
			next, message = n.branch(c, now)
		}
		if n.Kind == "wait" {
			now = now.Add(time.Duration(n.Seconds) * time.Second)
			message = fmt.Sprintf("等待 %d 秒", n.Seconds)
		}
		if n.OnFailure != 0 {
			message += fmt.Sprintf("，失败时通知 #%d", n.OnFailure)
		}
		out.Steps = append(out.Steps, WorkflowStep{NodeID: id, Kind: n.Kind, State: "preview", Message: message})
		id = next
	}
	old, e := r.workflowVersions(ctx, " WHERE published_certificate=?", d.CertificateID)
	if e != nil {
		return out, e
	}
	if len(old) == 0 {
		out.Changes = append(out.Changes, "首次发布")
		return out, nil
	}
	prior := old[0].Definition
	if d.CertificateVersion != prior.CertificateVersion || !maps.Equal(old[0].bindings, bindings) {
		out.Changes = append(out.Changes, "证书、账户或核验策略版本变更")
	}
	if d.Nodes[0].ID != prior.Nodes[0].ID {
		out.Changes = append(out.Changes, "入口节点变更")
	}
	for _, n := range d.Nodes {
		previous := prior.node(n.ID)
		if previous.ID == 0 {
			out.Changes = append(out.Changes, fmt.Sprintf("新增 #%d", n.ID))
		} else if previous != n {
			out.Changes = append(out.Changes, fmt.Sprintf("修改 #%d", n.ID))
		}
	}
	for _, n := range prior.Nodes {
		if d.node(n.ID).ID == 0 {
			out.Changes = append(out.Changes, fmt.Sprintf("删除 #%d", n.ID))
		}
	}
	sort.Strings(out.Changes)
	return out, nil
}
