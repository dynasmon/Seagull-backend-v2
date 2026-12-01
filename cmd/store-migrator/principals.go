package main

import (
	"fmt"

	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
)

func passwords(directory string, grants []clickhouse.Grant) (map[clickhouse.Component]config.Secret, error) {
	names := make([]string, 0, len(grants))
	for _, grant := range grants {
		names = append(names, string(grant.Component))
	}
	read, err := config.ReadSecrets(directory, names)
	if err != nil {
		return nil, fmt.Errorf("read the store principals: %w", err)
	}

	secrets := make(map[clickhouse.Component]config.Secret, len(read))
	for _, grant := range grants {
		secrets[grant.Component] = read[string(grant.Component)]
	}
	return secrets, nil
}
