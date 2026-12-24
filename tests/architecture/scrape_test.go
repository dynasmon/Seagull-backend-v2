package architecture_test

import (
	"maps"
	"net"
	"slices"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/dynasmon/Seagull-backend-v2/tests/signals"
)

const (
	scrapeNetwork        = "operations"
	observabilityProfile = "observability"
)

type scrapeConfiguration struct {
	RuleFiles     []string `yaml:"rule_files"`
	ScrapeConfigs []struct {
		JobName       string `yaml:"job_name"`
		StaticConfigs []struct {
			Targets []string `yaml:"targets"`
		} `yaml:"static_configs"`
	} `yaml:"scrape_configs"`
}

type observedStack struct {
	Networks map[string]struct {
		Internal bool `yaml:"internal"`
	} `yaml:"networks"`
	Services map[string]struct {
		Profiles    []string          `yaml:"profiles"`
		Networks    []string          `yaml:"networks"`
		Environment map[string]string `yaml:"environment"`
		Volumes     []string          `yaml:"volumes"`
	} `yaml:"services"`
}

func readScrapeConfiguration(t *testing.T) scrapeConfiguration {
	t.Helper()
	var parsed scrapeConfiguration
	if err := yaml.Unmarshal(read(t, "deploy", "prometheus", prometheusConfig), &parsed); err != nil {
		t.Fatalf("deploy/prometheus/%s: %v", prometheusConfig, err)
	}
	return parsed
}

func readObservedStack(t *testing.T) observedStack {
	t.Helper()
	var parsed observedStack
	if err := yaml.Unmarshal(read(t, "deploy", "compose.yaml"), &parsed); err != nil {
		t.Fatalf("compose.yaml: %v", err)
	}
	for _, name := range []string{"prometheus", "grafana"} {
		if _, declared := parsed.Services[name]; !declared {
			t.Fatalf("compose.yaml runs no %s", name)
		}
	}
	return parsed
}

func TestPrometheusScrapesEveryServiceWhereItAnswers(t *testing.T) {
	document := signals.Read(t)
	stack := readObservedStack(t)
	scraped := map[string][]string{}
	for _, job := range readScrapeConfiguration(t).ScrapeConfigs {
		if _, twice := scraped[job.JobName]; twice {
			t.Errorf("deploy/prometheus/%s scrapes the job %s twice", prometheusConfig, job.JobName)
		}
		if document.Services[job.JobName] == nil {
			t.Errorf("deploy/prometheus/%s scrapes a job %q, and docs/%s declares no service by that name", prometheusConfig, job.JobName, signalContract)
		}
		scraped[job.JobName] = []string{}
		for _, static := range job.StaticConfigs {
			scraped[job.JobName] = append(scraped[job.JobName], static.Targets...)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(document.Services)) {
		service, declared := stack.Services[name]
		if !declared {
			t.Errorf("docs/%s declares %s, which compose.yaml does not run", signalContract, name)
			continue
		}
		_, port, err := net.SplitHostPort(service.Environment["SEAGULL_OPS_ADDRESS"])
		if err != nil {
			t.Errorf("%s answers the scraper at %q: %v", name, service.Environment["SEAGULL_OPS_ADDRESS"], err)
			continue
		}
		if want := []string{net.JoinHostPort(name, port)}; !slices.Equal(scraped[name], want) {
			t.Errorf("deploy/prometheus/%s scrapes %s at %v, and it answers at %v", prometheusConfig, name, scraped[name], want)
		}
		if !slices.Contains(service.Networks, scrapeNetwork) {
			t.Errorf("%s does not join %s, the network the scraper reaches it on", name, scrapeNetwork)
		}
	}
}

func TestPrometheusLoadsEveryRuleFileBesideIt(t *testing.T) {
	rules, _ := readAlertRules(t)
	loaded := slices.Sorted(slices.Values(readScrapeConfiguration(t).RuleFiles))
	if want := slices.Sorted(maps.Keys(rules)); !slices.Equal(loaded, want) {
		t.Errorf("deploy/prometheus/%s loads %v, and the rule files beside it are %v", prometheusConfig, loaded, want)
	}
}

// What a service measures is read over a network that reaches its operational
// listener and nothing else: the scraper shares none with a store or a broker,
// and Grafana, which an operator signs in to, reaches the scraper alone.
func TestTheScraperReachesTheServicesOnANetworkNoStoreJoins(t *testing.T) {
	document := signals.Read(t)
	stack := readObservedStack(t)
	scraper, grafana := stack.Services["prometheus"], stack.Services["grafana"]
	if !stack.Networks[scrapeNetwork].Internal {
		t.Errorf("%s is not internal, so a service's operational listener would be on a network with a way out", scrapeNetwork)
	}
	if !slices.Contains(scraper.Networks, scrapeNetwork) {
		t.Errorf("prometheus joins %v, and the services answer it on %s", scraper.Networks, scrapeNetwork)
	}
	if !slices.ContainsFunc(grafana.Networks, func(network string) bool { return slices.Contains(scraper.Networks, network) }) {
		t.Errorf("grafana joins %v and prometheus %v, so Grafana cannot reach what it reads", grafana.Networks, scraper.Networks)
	}
	for _, name := range []string{"prometheus", "grafana"} {
		if profiles := stack.Services[name].Profiles; !slices.Equal(profiles, []string{observabilityProfile}) {
			t.Errorf("%s runs under %v, and make up starts it unless it runs under %s alone", name, profiles, observabilityProfile)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(stack.Services)) {
		if name == "prometheus" || name == "grafana" {
			continue
		}
		for _, network := range stack.Services[name].Networks {
			switch {
			case slices.Contains(grafana.Networks, network):
				t.Errorf("grafana shares %s with %s, and it reaches prometheus alone", network, name)
			case network == scrapeNetwork && document.Services[name] == nil:
				t.Errorf("%s joins %s, which the scraper reaches services on, and docs/%s declares no service by that name", name, scrapeNetwork, signalContract)
			case network != scrapeNetwork && slices.Contains(scraper.Networks, network):
				t.Errorf("prometheus shares %s with %s, and it reaches what it scrapes on %s alone", network, name, scrapeNetwork)
			}
		}
	}
}
