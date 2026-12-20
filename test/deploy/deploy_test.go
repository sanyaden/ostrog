package deploy

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The three listeners: admin API with Trino's access control, the guard, MCP.
var listenerPorts = []int{8082, 8090, 8181}

func repoFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(path)))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

type object = map[string]any

// documents returns every YAML document of a file of the repository.
func documents(t *testing.T, path string) []object {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(repoFile(t, path)))
	var docs []object
	for {
		var doc object
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return docs
		}
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}
}

// at walks nested maps and lists: at(doc, "spec", "containers", 0, "image").
func at(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, step := range path {
		switch key := step.(type) {
		case string:
			m, ok := v.(object)
			if !ok {
				t.Fatalf("at %v: %q is asked of something that is not a map", path, key)
			}
			v = m[key]
		case int:
			l, ok := v.([]any)
			if !ok || key >= len(l) {
				t.Fatalf("at %v: no item %d", path, key)
			}
			v = l[key]
		}
	}
	return v
}

func find(t *testing.T, docs []object, kind, name string) object {
	t.Helper()
	for _, d := range docs {
		if d["kind"] == kind && at(t, d, "metadata", "name") == name {
			return d
		}
	}
	t.Fatalf("no %s named %q", kind, name)
	return nil
}

func ints(t *testing.T, list any, field string) []int {
	t.Helper()
	var out []int
	for _, item := range list.([]any) {
		out = append(out, item.(object)[field].(int))
	}
	sort.Ints(out)
	return out
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestTheImageExposesTheListenersOfTheExampleConfiguration(t *testing.T) {
	var cfg struct {
		Listen      string `yaml:"listen"`
		GuardListen string `yaml:"guard_listen"`
		MCPListen   string `yaml:"mcp_listen"`
	}
	if err := yaml.Unmarshal([]byte(repoFile(t, "examples/ostrog.yaml")), &cfg); err != nil {
		t.Fatal(err)
	}
	var configured []int
	for _, addr := range []string{cfg.Listen, cfg.GuardListen, cfg.MCPListen} {
		port, err := strconv.Atoi(strings.TrimPrefix(addr, ":"))
		if err != nil {
			t.Fatalf("listener %q: %v", addr, err)
		}
		configured = append(configured, port)
	}
	sort.Ints(configured)
	if !equal(configured, listenerPorts) {
		t.Fatalf("examples/ostrog.yaml listens on %v, the deployment files assume %v", configured, listenerPorts)
	}

	m := regexp.MustCompile(`(?m)^EXPOSE (.+)$`).FindStringSubmatch(repoFile(t, "Dockerfile"))
	if m == nil {
		t.Fatal("the Dockerfile has no EXPOSE line")
	}
	var exposed []int
	for _, f := range strings.Fields(m[1]) {
		port, err := strconv.Atoi(f)
		if err != nil {
			t.Fatal(err)
		}
		exposed = append(exposed, port)
	}
	sort.Ints(exposed)
	if !equal(exposed, listenerPorts) {
		t.Errorf("the Dockerfile exposes %v, want %v", exposed, listenerPorts)
	}
}

func TestTheImageRunsAsNonRootWithAHealthCheck(t *testing.T) {
	dockerfile := repoFile(t, "Dockerfile")
	for _, want := range []string{`HEALTHCHECK`, `"/ostrog", "healthcheck"`, ":nonroot\n"} {
		if !strings.Contains(dockerfile, want) {
			t.Errorf("the Dockerfile lacks %q", want)
		}
	}
	// The manifest sets runAsNonRoot, and the kubelet refuses to start a container whose image
	// names its user: it can tell that a user is not root only from a number.
	m := regexp.MustCompile(`(?m)^USER (\S+)$`).FindAllStringSubmatch(dockerfile, -1)
	if len(m) == 0 {
		t.Fatal("the Dockerfile sets no user")
	}
	user := m[len(m)-1][1]
	uid, err := strconv.Atoi(strings.Split(user, ":")[0])
	if err != nil || uid == 0 {
		t.Errorf("the image runs as %q, want a numeric user other than 0", user)
	}
}

func TestKubernetesDeploymentIsLockedDownAndProbed(t *testing.T) {
	docs := documents(t, "deploy/kubernetes/ostrog.yaml")
	pod := at(t, find(t, docs, "Deployment", "ostrog"), "spec", "template", "spec")
	if at(t, pod, "automountServiceAccountToken") != false {
		t.Error("the pod mounts a service account token it has no use for")
	}
	if at(t, pod, "securityContext", "runAsNonRoot") != true {
		t.Error("the pod may run as root")
	}
	c := at(t, pod, "containers", 0)
	sc := at(t, c, "securityContext")
	if at(t, sc, "allowPrivilegeEscalation") != false || at(t, sc, "readOnlyRootFilesystem") != true {
		t.Error("the container may escalate privileges or write to its root file system")
	}
	if drop := at(t, sc, "capabilities", "drop").([]any); len(drop) != 1 || drop[0] != "ALL" {
		t.Errorf("capabilities dropped: %v, want ALL", drop)
	}
	if got := ints(t, at(t, c, "ports"), "containerPort"); !equal(got, listenerPorts) {
		t.Errorf("container ports %v, want %v", got, listenerPorts)
	}
	if at(t, c, "readinessProbe", "httpGet", "path") != "/readyz" {
		t.Error("readiness is not /readyz, which includes reaching the audit log")
	}
	for _, probe := range []string{"livenessProbe", "startupProbe"} {
		if at(t, c, probe, "httpGet", "path") != "/healthz" {
			t.Errorf("%s is not /healthz", probe)
		}
	}
	if at(t, c, "resources", "requests") == nil || at(t, c, "resources", "limits", "memory") == nil {
		t.Error("the container has no resource requests or no memory limit")
	}

	svc := find(t, docs, "Service", "ostrog")
	if got := ints(t, at(t, svc, "spec", "ports"), "port"); !equal(got, listenerPorts) {
		t.Errorf("service ports %v, want %v", got, listenerPorts)
	}
	if at(t, svc, "spec", "type") != nil {
		t.Error("the Service is published outside the cluster; the access-control port must stay private")
	}
	if at(t, find(t, docs, "PodDisruptionBudget", "ostrog"), "spec", "minAvailable") != 1 {
		t.Error("the PodDisruptionBudget does not keep one process up")
	}
}

// Secrets reach a cluster from the operator's machine or secret store, never from this repository.
func TestNoManifestCarriesASecret(t *testing.T) {
	for _, path := range []string{"deploy/kubernetes/ostrog.yaml", "deploy/kubernetes-local/stack.yaml", "deploy/kubernetes-local/namespace.yaml"} {
		for _, d := range documents(t, path) {
			if d["kind"] == "Secret" {
				t.Errorf("%s holds a Secret", path)
			}
		}
	}
	for _, path := range []string{"deploy/kubernetes/kustomization.yaml", "deploy/kubernetes-local/kustomization.yaml"} {
		if d := documents(t, path)[0]; d["secretGenerator"] != nil {
			t.Errorf("%s generates a Secret from committed values", path)
		}
	}
	// What the ostrog pods get is named, not written out.
	c := at(t, find(t, documents(t, "deploy/kubernetes/ostrog.yaml"), "Deployment", "ostrog"), "spec", "template", "spec", "containers", 0)
	if c.(object)["env"] != nil {
		t.Error("the Deployment sets environment values itself; they belong in the Secret")
	}
	if at(t, c, "envFrom", 0, "secretRef", "name") != "ostrog-secrets" {
		t.Error("the Deployment does not read its environment from the Secret ostrog-secrets")
	}
}

func TestLocalClusterBuildsOnTheManifestAndUsesTheLocalImage(t *testing.T) {
	base := documents(t, "deploy/kubernetes/kustomization.yaml")[0]
	if r := at(t, base, "resources").([]any); len(r) != 1 || r[0] != "ostrog.yaml" {
		t.Errorf("the base lists %v, want only ostrog.yaml", r)
	}
	local := documents(t, "deploy/kubernetes-local/kustomization.yaml")[0]
	want := []any{"namespace.yaml", "../kubernetes", "stack.yaml"}
	got := at(t, local, "resources").([]any)
	if len(got) != len(want) {
		t.Fatalf("resources %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("resources %v, want %v", got, want)
		}
	}
	// The image name the transformer replaces must be the one the manifest carries.
	image := at(t, find(t, documents(t, "deploy/kubernetes/ostrog.yaml"), "Deployment", "ostrog"),
		"spec", "template", "spec", "containers", 0, "image").(string)
	replaced := at(t, local, "images", 0, "name").(string)
	if !strings.HasPrefix(image, replaced+":") {
		t.Errorf("the overlay replaces %q, the manifest has %q", replaced, image)
	}
	localImage := at(t, local, "images", 0, "newName").(string) + ":" + at(t, local, "images", 0, "newTag").(string)
	script := repoFile(t, "scripts/k8s-local.sh")
	if !strings.Contains(script, "image="+localImage+"\n") {
		t.Errorf("scripts/k8s-local.sh does not build %s", localImage)
	}
	if ns := at(t, local, "namespace"); ns != at(t, documents(t, "deploy/kubernetes-local/namespace.yaml")[0], "metadata", "name") ||
		!strings.Contains(script, "namespace="+ns.(string)+"\n") {
		t.Error("the namespace differs between kustomization.yaml, namespace.yaml and scripts/k8s-local.sh")
	}
}

// The local cluster runs the images of the Compose stack, and its Services carry the host
// names the shared configuration files use.
func TestLocalClusterMatchesTheComposeStack(t *testing.T) {
	versions := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^([A-Z_]+_VERSION)=(\S+)$`).FindAllStringSubmatch(repoFile(t, "deploy/.env.example"), -1) {
		versions[m[1]] = m[2]
	}
	stack := documents(t, "deploy/kubernetes-local/stack.yaml")
	for name, want := range map[string]string{
		"postgres":     "postgres:" + versions["POSTGRES_VERSION"],
		"unitycatalog": "unitycatalog/unitycatalog:" + versions["UC_VERSION"],
		"trino":        "trinodb/trino:" + versions["TRINO_VERSION"],
	} {
		pod := at(t, find(t, stack, "Deployment", name), "spec", "template", "spec")
		if got := at(t, pod, "containers", 0, "image"); got != want {
			t.Errorf("%s runs %v, deploy/.env.example says %s", name, got, want)
		}
		if at(t, pod, "enableServiceLinks") != false {
			t.Errorf("%s gets the Services' addresses in its environment", name)
		}
		find(t, stack, "Service", name)
	}
	for file, host := range map[string]string{
		"examples/ostrog.yaml":                       "http://unitycatalog:8080",
		"deploy/uc/etc/conf/hibernate.properties":    "//postgres:5432/",
		"deploy/trino/etc/access-control.properties": "http://ostrog:8181/",
		"deploy/trino/etc/catalog/lake.properties":   "http://unitycatalog:8080/",
		"deploy/postgres/init/10-ostrog-audit.sql":   "CREATE DATABASE ostrog_audit OWNER ostrog",
		"scripts/k8s-local.sh":                       "postgres://ostrog:ostrog-dev-only@postgres:5432/ostrog_audit",
	} {
		if !strings.Contains(repoFile(t, file), host) {
			t.Errorf("%s no longer has %q, which the local cluster relies on", file, host)
		}
	}
	if !strings.Contains(repoFile(t, "examples/ostrog.yaml"), "url: http://trino:8080") {
		t.Error("examples/ostrog.yaml no longer reaches Trino at http://trino:8080")
	}
}

// Every ConfigMap and Secret the manifests name is one the script creates, and the files it
// creates them from exist.
func TestTheScriptCreatesWhatTheManifestsMount(t *testing.T) {
	script := repoFile(t, "scripts/k8s-local.sh")
	named := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case object:
			for k, child := range x {
				if (k == "configMap" || k == "secretRef" || k == "secretKeyRef") && child != nil {
					named[child.(object)["name"].(string)] = true
				}
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	for _, path := range []string{"deploy/kubernetes/ostrog.yaml", "deploy/kubernetes-local/stack.yaml"} {
		for _, d := range documents(t, path) {
			walk(d)
		}
	}
	if len(named) != 5 {
		t.Errorf("the manifests name %d ConfigMaps and Secrets, want 5: %v", len(named), named)
	}
	for name := range named {
		if !regexp.MustCompile(`apply_generated (configmap|secret generic) ` + regexp.QuoteMeta(name) + `\b`).MatchString(script) {
			t.Errorf("scripts/k8s-local.sh does not create %q", name)
		}
	}
	for _, m := range regexp.MustCompile(`--from-file="\$here/([^"]+)"`).FindAllStringSubmatch(script, -1) {
		if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(m[1]))); err != nil {
			t.Errorf("the script reads %s: %v", m[1], err)
		}
	}
	// Trino reads its three files by these names.
	mounts := at(t, find(t, documents(t, "deploy/kubernetes-local/stack.yaml"), "Deployment", "trino"),
		"spec", "template", "spec", "containers", 0, "volumeMounts").([]any)
	for _, mnt := range mounts {
		if sub := mnt.(object)["subPath"].(string); !strings.Contains(script, "/"+sub+`"`) {
			t.Errorf("Trino mounts %s, which the script does not put in the ConfigMap", sub)
		}
	}
}

// The Compose stack is for one machine: nothing it publishes is reachable from another.
func TestComposePublishesOnLoopbackOnlyAndTakesItsKeysFromTheEnvironment(t *testing.T) {
	compose := documents(t, "deploy/compose.yaml")[0]
	services := at(t, compose, "services").(object)
	for name, svc := range services {
		ports, _ := svc.(object)["ports"].([]any)
		for _, p := range ports {
			if !strings.HasPrefix(p.(string), "127.0.0.1:") {
				t.Errorf("service %s publishes %v beyond this machine", name, p)
			}
		}
	}
	for _, name := range []string{"ostrog", "ostrog-second"} {
		env := at(t, services, name, "environment").(object)
		for _, key := range []string{"OSTROG_ADMIN_TOKEN", "OSTROG_OPA_PATH_KEY"} {
			if v, _ := env[key].(string); !strings.HasPrefix(v, "${"+key+":?") {
				t.Errorf("%s: %s is %q, want it required from the environment", name, key, v)
			}
		}
		if v := at(t, services, name, "volumes", 0); v != "${OSTROG_CONFIG_DIR:-../examples}:/etc/ostrog:ro" {
			t.Errorf("%s mounts its configuration as %v", name, v)
		}
	}
	if bytes.Contains([]byte(repoFile(t, ".dockerignore")), []byte("deploy/.env")) == false {
		t.Error("deploy/.env, which holds the keys, may be sent into the image build")
	}
}
