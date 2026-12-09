package checks

import "testing"

func TestRunsOutside(t *testing.T) {
	procs := []process{
		{comm: "nginx", cmdline: "nginx: master process nginx"},
		{comm: "PM2 v5.3.0: God", cmdline: "PM2 v5.3.0: God Daemon (/root/.pm2)"},
		{comm: "node", cmdline: "node /var/www/app/server.js"},
	}
	cases := []struct {
		u    unit
		want bool
	}{
		{unit{id: "nginx.service", program: "nginx"}, true},
		{unit{id: "pm2-root.service", program: "pm2", pm2Home: "/root/.pm2"}, true},
		{unit{id: "pm2-web.service", program: "pm2", pm2Home: "/home/web/.pm2"}, false},
		{unit{id: "mysqld.service", program: "mysqld"}, false},
		{unit{id: "app.service", program: "node"}, false},
	}
	for _, c := range cases {
		if got := runsOutside(c.u, procs); got != c.want {
			t.Errorf("%s: %v, want %v", c.u.id, got, c.want)
		}
	}
}
