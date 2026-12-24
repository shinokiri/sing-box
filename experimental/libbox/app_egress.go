package libbox

import (
	"errors"

	"github.com/sagernet/sing-box/common/appegress"
)

func AppEgressState() string {
	if !useAppEgressStore {
		return "unsupported"
	}
	return appegress.Store(sAppEgressPath).State()
}

func InitAppEgress() {
	if useAppEgressStore {
		appegress.Store(sAppEgressPath).Initialize()
	}
}

func AppEgressSelection() (string, error) {
	if !useAppEgressStore {
		return "", errors.New("unsupported build")
	}
	return appegress.Store(sAppEgressPath).SelectionJSON()
}

func AppEgressChoices(configContent string) (string, error) {
	if !useAppEgressStore {
		return "", errors.New("unsupported build")
	}
	o, err := parseConfig(baseContext(nil), configContent)
	if err != nil {
		return "", err
	}
	return appegress.Choices(&o)
}

func SaveAppEgressSelection(configContent string, data string) error {
	if !useAppEgressStore {
		return errors.New("unsupported build")
	}
	o, err := parseConfig(baseContext(nil), configContent)
	if err != nil {
		return err
	}
	if err = appegress.CheckSelection(&o, []byte(data)); err != nil {
		return err
	}
	return appegress.Store(sAppEgressPath).Save([]byte(data))
}

func PauseAppEgress() error {
	if !useAppEgressStore {
		return errors.New("unsupported build")
	}
	return appegress.Store(sAppEgressPath).Pause()
}

func (s *CommandServer) LiveEgressDigest() string {
	if s == nil || s.StartedService == nil || !useAppEgressStore {
		return ""
	}
	return s.StartedService.ActiveEgressDigest()
}
